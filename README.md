# log-redactor — share your log without leaking secrets

[![CI](https://github.com/DarkSoul-96/log-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/DarkSoul-96/log-redactor/actions/workflows/ci.yml)

For anyone pasting a log into a bug report, a forum, or a chat with support:
this dependency-free Python CLI replaces emails, IP addresses, tokens,
passwords, and card numbers with readable placeholders — **offline**, before
the log leaves your machine.

> **Transparency:** Built with AI assistance under Mohamed's supervision and
> review — not hand-written by him.
> **الشفافية:** اتعمل بمساعدة الذكاء الاصطناعي وتحت إشراف محمد ومراجعته،
> مش مكتوب بإيده.

## Try it | جرّبه

```bash
python3 log_redactor.py examples/sample.log
```

```text
2026-12-14T09:15:02 INFO  login ok user=[REDACTED:email] ip=[REDACTED:ipv4]
2026-12-14T09:15:04 WARN  db connect password=[REDACTED:secret] host=db.internal
2026-12-14T09:15:05 INFO  Authorization: Bearer [REDACTED:bearer-token]
2026-12-14T09:15:07 INFO  payment card [REDACTED:card] approved
2026-12-14T09:15:09 INFO  wrote /home/[REDACTED:username]/app/output.txt in 3 seconds
```

Pipe any log through it, save a cleaned copy, or use it as a CI gate:

```bash
tail -n 200 app.log | python3 log_redactor.py > clean.log
python3 log_redactor.py app.log -o clean.log --report   # JSON counts on stderr
python3 log_redactor.py app.log --check                 # exit 1 if anything sensitive
python3 log_redactor.py app.log --keep-ips              # IPs are fine to share
```

## Details | التفاصيل

What it redacts, in order (most specific first):

- **Private-key blocks**, **JWTs**, **Bearer tokens**, and known token shapes
  (AWS access keys, GitHub and Slack tokens, `sk-…` API keys).
- **`password=…` / `api_key: …` style assignments** — the key stays, the
  value goes, quoted or not.
- **Email addresses** (`--keep-emails` to keep them).
- **Card numbers** — only when the digits pass the Luhn checksum, so order
  numbers and timestamps survive.
- **IPv4** (each octet validated) and **IPv6** (validated with Python's
  `ipaddress` module, so times like `09:15:02` and MAC addresses are not
  mistaken for it) — `--keep-ips` to keep them.
- **MAC addresses** and the **username in home paths**
  (`/home/<you>/…`, `/Users/<you>/…`, `C:\Users\<you>\…`).

Placeholders keep the log readable: you can still see *that* a password was
there and follow the story, without seeing the password. The original file
is never modified — output goes to stdout or to the `-o` path you choose.

No dependencies; Python 3.9+. This is a safety net, not a guarantee: skim
the cleaned log before sharing, because no pattern list catches everything
(a person's name in free text, for example, is left alone).

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## بالعربية

أداة بايثون صغيرة من غير أي مكتبات خارجية: بتنضّف أي لوج قبل ما تشاركه في
تقرير خطأ أو منتدى أو شات دعم — بتشيل الإيميلات وعناوين الـIP والتوكنز
وكلمات السر وأرقام الكروت (بعد التأكد بمعادلة Luhn عشان أرقام الطلبات ما
تتأثرش) واسم المستخدم في مسارات الهوم، وبتحط مكانها علامات واضحة زي
`[REDACTED:email]` فاللوج يفضل مقروء. الشغل كله أوفلاين على جهازك، والملف
الأصلي ما بيتغيّرش. وبرضه بص على النسخة النضيفة قبل المشاركة، لأن مفيش
أداة بتمسك كل حاجة.

## License

MIT — see [LICENSE](LICENSE).
