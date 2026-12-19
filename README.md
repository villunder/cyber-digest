# Cyber Digest

Monitor automat de securitate: agregă ~60 de surse RSS/Atom/JSON (CISA KEV, NVD, DNSC, CERT-EU, MSRC, vendori de threat intel,
presă de securitate), le deduplică, le scorează și le împarte în trei categorii: **Ținte** (Joomla, PHP, cPanel, Exim, BIND etc.),
**Critice** (RCE, zero-day, exploatare activă) și **General**. Rezultatul e un dashboard pe GitHub Pages.

## Ce produce
- `index.html` — dashboard publicat pe GitHub Pages (CVE-urile devin linkuri NVD, IOC-uri extrase, scor de risc).
- Email zilnic (opțional): o singură dată pe zi, la prima rulare după 08:00 ora României. Cere secretele `SMTP_*`.
- Notificări push ntfy (opțional) pentru alertele cu scor mare: `NTFY_TOPIC`.

## Când rulează
- **De 2 ori pe zi**, la 05:17 și 14:17 UTC (≈ 07:17 și 16:17 ora României iarna, 08:17 și 17:17 vara).
- Declanșatori: cron-ul din `.github/workflows/daily_digest.yml` și Worker-ul Cloudflare `cyber-digest-trigger`, care apelează
  `workflow_dispatch` la aceleași ore (secretul lui `GH_TOKEN` e în Cloudflare, nu în repo). Dacă amândoi pornesc, a doua rulare
  o anulează pe prima (`concurrency`), fără pagube.
- Rulare manuală: Actions → *Daily Security Digest* → Run workflow (opțiuni: ignoră cache-ul, trimite emailul acum).

## Stare și cache
`security_engine_cache.json` păstrează ETag/Last-Modified, articolele deja văzute și alertele trimise. Workflow-ul îl restaurează din
`actions/cache` și face un snapshot în repo cel mult o dată pe zi (ține repo-ul activ, GitHub oprește cron-urile după 60 de zile fără activitate).

## Surse
Lista e în `digest.py` (`RSS_SOURCES`): `name`, `url`, `priority`. Surse speciale: `type: cisa_kev` și `type: nvd_api` (JSON, cu URL-uri de rezervă).
Sursele rare au fereastră de 7 zile (`LONG_WINDOW_SOURCES`), cele de consum/hardware sunt filtrate strict (`NOISY_SOURCES`).
`tests/probe_feeds.py` (workflow *Probe Feeds*, manual) verifică de pe runner-ul GitHub ce URL-uri răspund.

## Dezvoltare
```
pip install -r requirements.txt
for t in tests/test_*.py; do python "$t"; done     # sau: python tests/test_digest.py
python digest.py                                   # generează index.html
```
Testele rulează automat la fiecare push (`.github/workflows/tests.yml`) și nu ating starea reală (folosesc un cache temporar).
