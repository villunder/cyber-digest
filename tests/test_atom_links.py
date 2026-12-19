import importlib.util, gzip, os, xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location("d", "digest.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

ATOM = ('<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>T</title>'
        '<link rel="replies" type="application/atom+xml" href="http://x.example/feeds/1/comments/default"/>'
        '<link rel="edit" href="http://x.example/edit"/>'
        '<link rel="alternate" type="text/html" href="http://x.example/2026/12/post.html"/></entry></feed>')
entry = ET.fromstring(ATOM).find("{http://www.w3.org/2005/Atom}entry")
assert d._entry_link(entry) == "http://x.example/2026/12/post.html", d._entry_link(entry)

RSS = ET.fromstring("<item><title>T</title><link>https://x.example/a</link></item>")
assert d._entry_link(RSS) == "https://x.example/a"
assert d._entry_link(ET.fromstring("<item><title>T</title></item>")) == "#"

raw = b"<rss><channel></channel></rss>"
assert d._maybe_gunzip(gzip.compress(raw)) == raw and d._maybe_gunzip(raw) == raw
print("ATOM LINK + GZIP TESTS PASSED")
