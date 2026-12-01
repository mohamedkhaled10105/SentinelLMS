# Vendored front-end assets

Served from our own origin only (no CDN), each with Subresource Integrity computed at render time by `{% sri %}`.
Downloaded with `npm pack`, which verifies the registry's sha512 integrity before extracting.
`sourceMappingURL` comments were removed (source maps are not shipped). Nothing else was changed.

| Package | Version | npm integrity of the tarball |
|---|---|---|
| bootstrap | 5.3.9 | sha512-20cU0rcfw8WdxtVbmfU+xT2EjvVTw9Ror/h1Qvd7DXCujRg8OO9mdBCsmTHdJFf3BuadmBNJtgIuUXsBqSkk/w== |
| bootstrap-icons | 1.11.3 | sha512-+3lpHrCw/it2/7lBL15VR0HEumaBss0+f/Lb6ZvHISn1mlK83jjFpooTLsMWbIjJMDjDjOExMsTxnXSIT4k4ww== |
| htmx.org | 2.0.11 | sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA== |

SHA-384 of the files as committed:

```
sha384-1mpwkwPxwUYobttwAe8a69A6lkXoBGOF9vof/uG1lcb8L+Mf25artcl+JBRkV1bc  bootstrap/bootstrap.min.css
sha384-thVJ3Lobd2ZRsqzaWG6FPYjpq1ermfGHqFRv3fzN1+rUIibP6DPvIJfVuim76E+D  bootstrap/bootstrap.bundle.min.js
sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg  htmx/htmx.min.js
```

To update: bump the version, re-run `npm pack`, copy the same files, strip sourceMappingURL lines, update this table.

Bootstrap Icons: only the 29 icons the pages use, combined into `bootstrap-icons/icons.svg` (17 KB instead
of the full 700 KB sprite) by `scripts/build_icon_sprite.py`. The icon paths are unchanged; the file has no
scripts or external references.
