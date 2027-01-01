# Adding a language

Copy `ar.json` to a file named after your language, such as `fr.json`, and translate the right-hand side. Restart the monitor and the language appears in Settings. Nothing else needs changing.

```json
{
  "name": "Français",
  "dir": "ltr",
  "axis": 0,
  "strings": {
    "Devices": "Appareils",
    "Most data {p}": "Le plus de données {p}",
    "{n} program||{n} programs": {"one": "{n} programme", "other": "{n} programmes"}
  }
}
```

- `name` is what people see in the list, in the language itself.
- `dir` is `rtl` for languages written from right to left. The whole layout mirrors.
- `axis` adds room, in pixels, beside the charts if your units are long.
- The left side is the exact English text. Anything you leave out stays in English, so you can translate a part first.
- `{n}`, `{n2}` and `{n3}` stand for numbers. Other names in braces stand for any text, which is translated on its own. Keep every one of them, in any order.
- For words that change with the number, give the forms your language uses: `zero`, `one`, `two`, `few`, `many`, `other`. `other` is required.
- `||` joins English texts that share one translation.

Then run `python3 app/test_monitor.py`, which finds missing or misspelled names in braces.
