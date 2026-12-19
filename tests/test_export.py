import importlib.util, datetime, json, os, tempfile

spec = importlib.util.spec_from_file_location("d", "digest.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

now = datetime.datetime.now(datetime.timezone.utc)

def art(title, score, cves=()):
    return {"title": title, "link": "https://ex.com/" + title.replace(" ", "-"), "source": "Src",
            "date": now, "risk_score": score, "is_new": True, "iocs": {"cves": list(cves), "ips": []}}

cat = {"targeted": [art("Joomla RCE", 140, ["CVE-2026-1111"])],
       "critical": [art("Big bug", 90)],
       "general": [art("n%d" % i, 10) for i in range(200)]}
p = json.loads(d.build_json_export(cat))
assert p["counts"] == {"all": 202, "targeted": 1, "critical": 1, "general": 200}, p["counts"]
assert len(p["items"]) == d.EXPORT_MAX_ITEMS
assert [p["items"][0]["cat"], p["items"][1]["cat"], p["items"][2]["cat"]] == ["t", "c", "g"]
assert p["items"][0]["cves"] == ["CVE-2026-1111"] and p["items"][0]["new"] is True
assert p["items"][0]["date"].startswith(str(now.year))

with tempfile.TemporaryDirectory() as tmp:
    path = d.write_json_export(cat, os.path.join(tmp, "out"))
    assert os.path.basename(path) == "digest_latest.json"
    assert json.load(open(path, encoding="utf-8"))["version"] == 1
    assert [f for f in os.listdir(os.path.dirname(path)) if f.endswith(".tmp")] == []

# gol: nu crapă
assert json.loads(d.build_json_export({"targeted": [], "critical": [], "general": []}))["items"] == []
print("test_export OK")
