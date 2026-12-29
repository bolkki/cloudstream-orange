#!/usr/bin/env python3
"""Publish exactly one prerelease APK; point the tag to its upstream source commit."""
import hashlib, json, os, pathlib, subprocess, sys, urllib.request, urllib.parse, urllib.error

def run(*args):
    subprocess.run(args,check=True)

def api(path,method="GET",body=None):
    args=["gh","api","--method",method,path]
    if body is None:
        result=subprocess.run(args,capture_output=True,text=True)
    else:
        result=subprocess.run(args+["--input","-"],input=json.dumps(body),capture_output=True,text=True)
    if result.returncode:
        if method=="GET" and "HTTP 404" in result.stderr:return None
        raise RuntimeError("GitHub API request failed: "+result.stderr)
    return json.loads(result.stdout) if result.stdout.strip() else None

def upload(rel,filename,content_type,data):
    address=rel["upload_url"].split("{",1)[0]+"?"+urllib.parse.urlencode({"name":filename})
    req=urllib.request.Request(address,data=data,method="POST",headers={
        "Authorization":"Bearer "+os.environ["GH_TOKEN"],
        "Content-Type":content_type,"Accept":"application/vnd.github+json",
        "User-Agent":"CloudStream-Orange-Release"})
    with urllib.request.urlopen(req,timeout=120) as response:
        added=json.load(response)
    if added["size"]!=len(data) or added["content_type"]!=content_type:
        raise RuntimeError("Uploaded asset size/type mismatch")
    if added.get("digest") and added["digest"]!="sha256:"+hashlib.sha256(data).hexdigest():
        raise RuntimeError("Uploaded asset digest mismatch")
    return added

def main():
    root=pathlib.Path(sys.argv[1]);meta=json.loads((root/"build-info.json").read_text())
    upstream=json.loads((root/"upstream-meta.json").read_text());repo=os.environ["GITHUB_REPOSITORY"];sha=meta["revision"]
    assert sha==upstream["revision"] and meta["update_repo"]==repo
    apk=(root/"app-prerelease-release.apk").read_bytes()
    assert hashlib.sha256(apk).hexdigest()==meta["sha256"]
    prefix="repos/"+repo
    # Verify that we still have the expected upstream tag; refuse a moving input.
    ref=api("repos/recloudstream/cloudstream/git/ref/tags/pre-release")
    if ref["object"]["sha"]!=sha:raise RuntimeError("Upstream moved during build; retry next run")
    # No shallow push: fetch the upstream source history for an exact lightweight tag.
    run("git","fetch","--no-tags","https://github.com/recloudstream/cloudstream.git",sha)
    run("git","cat-file","-e",sha+"^{commit}")
    release=api(prefix+"/releases/tags/pre-release")
    if release and release.get("draft"):raise RuntimeError("Unexpected draft release; manual review required")
    # Previous build metadata guards version code against accidental downgrades.
    if release:
        info_assets=[a for a in release["assets"] if a["name"].startswith("build-info-") and a["name"].endswith(".json")]
        for asset in info_assets:
            with urllib.request.urlopen(asset["browser_download_url"],timeout=30) as response:
                previous=json.load(response)
            if meta["version_code"]<previous["version_code"]:raise RuntimeError("Refusing a lower version code")
    public_notes=(f"Unofficial personal Orange edition, {meta['version']} ({sha[:7]}).\n\n"
        f"Accent: #F74008. Android package and Orange signing certificate retained.\n"
        f"Upstream source: https://github.com/recloudstream/cloudstream/tree/{sha}\n"
        "This repository contains the reproducible modifications. This is not an official CloudStream release.\n\n"
        f"APK SHA-256: `{meta['sha256']}`\n\nUpstream release notes:\n"+upstream["body"])[:12000]
    if not release:
        run("git","push","origin",sha+":refs/tags/pre-release")
        release=api(prefix+"/releases","POST",{"tag_name":"pre-release","name":"CloudStream Orange prerelease","body":public_notes,"draft":False,"prerelease":True})
    apk_name=f"CloudStream-Orange-{sha[:7]}.apk";meta_name=f"build-info-{sha[:7]}.json"
    # If a retry left the new asset, reuse it only when its server digest and type match.
    def ensure(name,ctype,data):
        available=api(prefix+"/releases/"+str(release["id"]))["assets"]
        for asset in available:
            if asset["name"]==name:
                if asset["content_type"]==ctype and asset.get("digest")=="sha256:"+hashlib.sha256(data).hexdigest():return asset
                # Do not replace a possibly valid existing same-revision asset without review.
                raise RuntimeError("Conflicting asset name; verify or remove it manually: "+name)
        return upload(release,name,ctype,data)
    new=ensure(apk_name,"application/vnd.android.package-archive",apk)
    mi=ensure(meta_name,"application/json",(root/"build-info.json").read_bytes())
    # The new APK is fully uploaded before deleting old assets. Only then move the tag.
    current=api(prefix+"/releases/"+str(release["id"]))
    for a in current["assets"]:
        if a["id"] not in {new["id"],mi["id"]} and (a["name"].endswith(".apk") or a["name"].startswith("build-info-")):
            api(prefix+"/releases/assets/"+str(a["id"]),"DELETE")
    run("git","push","--force","origin",sha+":refs/tags/pre-release")
    api(prefix+"/releases/"+str(release["id"]),"PATCH",{"name":"CloudStream Orange prerelease","body":public_notes,"prerelease":True})
    final=api(prefix+"/releases/tags/pre-release")
    apk_assets=[a for a in final["assets"] if a["content_type"]=="application/vnd.android.package-archive"]
    if len(apk_assets)!=1 or apk_assets[0]["id"]!=new["id"] or api(prefix+"/git/ref/tags/pre-release")["object"]["sha"]!=sha:
        raise RuntimeError("Published channel failed final validation")
    print("Published:",apk_assets[0]["browser_download_url"])

if __name__=="__main__":main()
