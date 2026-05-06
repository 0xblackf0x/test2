import base64
import configparser
import pickle
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from django.db import connection
from django.shortcuts import render
from lxml import etree

config = configparser.ConfigParser()
config.read('core/static/core/navinfo.ini')

_SAFE_FILES_ROOT = Path(__file__).resolve().parent / "static" / "core" / "demo_safe"


def index(request):
    context = {"navinfo": config["DEFAULT"]["Index"]}
    return render(request, "core/index.html", context)


def testconn(request):
    context = {
        "navinfo": config["DEFAULT"]["CommandExec"],
        "stdout": "",
        "error": "",
    }
    if request.method == "POST":
        webAddr = (request.POST.get("serveraddr") or "").strip()
        if not webAddr:
            context["error"] = "Пустой адрес."
        else:
            cmd = "curl -sS -L --max-time 12 {}".format(webAddr)
            try:
                proc = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                out = (proc.stdout or "").strip()
                err = (proc.stderr or "").strip()
                if out:
                    context["stdout"] = out
                if err:
                    context["stdout"] = (
                        (context["stdout"] + "\n\n") if context["stdout"] else ""
                    ) + err
                if not context["stdout"]:
                    context["stdout"] = "(код выхода {})".format(proc.returncode)
            except subprocess.TimeoutExpired:
                context["error"] = "Таймаут."
            except OSError as exc:
                context["error"] = str(exc)
    return render(request, "utils/testconn.html", context)


def ssrf_demo(request):
    """Dedicated SSRF demo: user-supplied URL passed to urllib.request.urlopen via format()."""
    context = {"navinfo": config["DEFAULT"]["SSRF"], "result": "", "error": ""}
    if request.method == "POST":
        target = (request.POST.get("target_url") or "").strip()
        if target:
            try:
                with urllib.request.urlopen("{}".format(target), timeout=8) as resp:
                    snippet = resp.read(4096).decode("utf-8", errors="replace")
                context["result"] = snippet
            except (urllib.error.URLError, OSError, ValueError) as exc:
                context["error"] = str(exc)
        return render(request, "utils/ssrf.html", context)
    return render(request, "utils/ssrf.html", context)


def filerunner(request):
    if request.method == "GET":
        file = request.GET.get("file")
        if file not in (None, ""):
            cmd = "python3 {}".format(file)
            procOut = subprocess.check_output(
                cmd, shell=True, stderr=subprocess.STDOUT
            )
            context = {
                "stdout": procOut.decode("utf-8", errors="replace"),
                "file1": "dt.py",
                "file2": "version.py",
                "file3": "fibonacci.py",
                "navinfo": config["DEFAULT"]["FileInclusion"],
            }
            return render(request, "utils/filerunner.html", context)
    context = {
        "file1": "dt.py",
        "file2": "version.py",
        "file3": "fibonacci.py",
        "navinfo": config["DEFAULT"]["FileInclusion"],
    }
    return render(request, "utils/filerunner.html", context)


def userlookup(request):
    context = {"navinfo": config["DEFAULT"]["SQLi"], "stdout": []}
    if request.method == "POST":
        uname = request.POST.get("uname")
        sql = (
            'SELECT * FROM "auth_user" WHERE "auth_user"."username" = \'{}\''
        ).format(uname)
        with connection.cursor() as cursor:
            cursor.execute(sql)
            rows = cursor.fetchall()
        context = {
            "stdout": rows,
            "navinfo": config["DEFAULT"]["SQLi"],
        }
        return render(request, "utils/userlookup.html", context)
    return render(request, "utils/userlookup.html", context)


def demo_xxe(request):
    """Policy: xxe → lxml.etree.fromstring / parse."""
    context = {"navinfo": config["DEFAULT"]["XXE"], "result": "", "error": ""}
    if request.method == "POST":
        xml_payload = request.POST.get("xml", "")
        if xml_payload:
            try:
                root = etree.fromstring("{}".format(xml_payload).encode("utf-8"))
                context["result"] = etree.tostring(root, encoding="unicode")
            except Exception as exc:
                context["error"] = str(exc)
        return render(request, "utils/demo_xxe.html", context)
    return render(request, "utils/demo_xxe.html", context)


def demo_deserialize(request):
    """Policy: unsafe-json-deserialize → pickle.loads (P1,data)."""
    context = {"navinfo": config["DEFAULT"]["Deserialize"], "result": "", "error": ""}
    if request.method == "POST":
        b64 = request.POST.get("blob", "")
        if b64.strip():
            try:
                raw = base64.b64decode("{}".format(b64))
                obj = pickle.loads(raw)
                context["result"] = repr(obj)
            except Exception as exc:
                context["error"] = str(exc)
        return render(request, "utils/demo_deserialize.html", context)
    return render(request, "utils/demo_deserialize.html", context)


def demo_redos(request):
    """Policy: redos → re.search (P1,pattern)."""
    context = {"navinfo": config["DEFAULT"]["ReDoS"], "match": "", "error": ""}
    haystack = "a" * 28 + "!"
    if request.method == "POST":
        pattern = request.POST.get("pattern", "")
        if pattern:
            try:
                m = re.search("{}".format(pattern), haystack)
                context["match"] = m.group(0) if m else "(нет совпадения)"
            except re.error as exc:
                context["error"] = str(exc)
        return render(request, "utils/demo_redos.html", context)
    return render(request, "utils/demo_redos.html", context)


def demo_path_read(request):
    """Policy: path-traversal → builtins.open (P1,file)."""
    context = {"navinfo": config["DEFAULT"]["PathRead"], "content": "", "error": ""}
    if request.method == "POST":
        rel = request.POST.get("name", "")
        if rel != "":
            pathstr = str(_SAFE_FILES_ROOT / "{}".format(rel))
            try:
                context["content"] = open(pathstr, "r", encoding="utf-8").read()
            except OSError as exc:
                context["error"] = str(exc)
        return render(request, "utils/demo_path_read.html", context)
    return render(request, "utils/demo_path_read.html", context)
