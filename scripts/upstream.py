#!/usr/bin/env python3
"""Download only the upstream prerelease and verify its asset digest if published."""
import hashlib, json, os, pathlib, re, subprocess, sys
import urllib.request, urllib.error

def api(path):
    return json.loads(subprocess.check_output(["gh","api",path],text=True))

def get_optional(path):
    result=subprocess.run(["gh","api",path],capture_output=True,text=True)
    if result.returncode:
        if "HTTP 404" in result.stderr:return None
        raise RuntimeError("GitHub API failed: "+result.stderr)
    return json.loads(result.stdout)

def main():
    out=pathlib.Path(sys.argv[1]);out.mkdir(exist_ok=True,parents=True)
    repo=os.environ["GITHUB_REPOSITORY"];up="recloudstream/cloudstream"
    tag=api("repos/"+up+"/git/ref/tags/pre-release")["object"]
    if tag["type"]!="commit" or not re.fullmatch("[0-9a-f]{40}",tag["sha"]):
        raise RuntimeError("Unsupported upstream tag reference")
    sha=tag["sha"]
    release=api("repos/"+up+"/releases/tags/pre-release")
    assets=[a for a in release["assets"] if a["name"]=="app-prerelease-release.apk"]
    if len(assets)!=1:raise RuntimeError("Official APK asset missing or ambiguous")
    asset=assets[0]
    previous=get_optional("repos/"+repo+"/releases/tags/pre-release")
    prev_tag=get_optional("repos/"+repo+"/git/ref/tags/pre-release")
    expected_name=f"CloudStream-Orange-{sha[:7]}.apk"
    prev_apks=[a for a in (previous or {}).get("assets",[]) if a["name"].endswith(".apk")]
    need=not(previous and not previous.get("draft") and prev_tag and prev_tag["object"]["sha"]==sha and len(prev_apks)==1 and prev_apks[0]["name"]==expected_name and prev_apks[0]["content_type"]=="application/vnd.android.package-archive" and any(a["name"]==f"build-info-{sha[:7]}.json" for a in previous["assets"]))
    with open(os.environ["GITHUB_ENV"],"a") as f:
        f.write(f"CS_REVISION={sha}\nCS_BUILD_NEEDED={str(need).lower()}\n")
    if not need:
        print("Custom release already up to date:",sha);return
    urllib.request.urlretrieve(asset["browser_download_url"],out/"upstream.apk")
    raw=(out/"upstream.apk").read_bytes()
    if len(raw)!=asset["size"]:raise RuntimeError("Upstream APK size mismatch")
    digest=asset.get("digest")
    if digest and digest!="sha256:"+hashlib.sha256(raw).hexdigest():raise RuntimeError("Upstream asset digest mismatch")
    (out/"upstream-meta.json").write_text(json.dumps({"revision":sha,"previous_release_id":(previous or {}).get("id"),"asset_id":asset["id"],"body":release.get("body") or ""}))
    print("Downloaded official release:",sha,len(raw))

if __name__=="__main__":main()
