# Compression, precompressed files and directory listings

> Tiếng Việt: [../vi/compression.md](../vi/compression.md)

Since 1.5.0 hitechcloud-edge compresses responses with **gzip**, **brotli** or **zstd**, chosen from the client's
`Accept-Encoding`, serves **precompressed files** (`.br`, `.zst`, `.gz` next to the original) and can list
directories (**autoindex**, HTML or JSON). This page also covers the conditional range requests of static files
(`If-Range`, `If-Match`).

## Dynamic compression

```
http {
    gzip on;     gzip_types text/css application/javascript application/json image/svg+xml;
    brotli on;   brotli_types text/css application/javascript application/json image/svg+xml;
    zstd on;     zstd_types text/css application/javascript application/json image/svg+xml;
    gzip_min_length 256;
}
```

Each coding has the same set of directives (allowed in `http`, `server`, `location`; `gzip`, `brotli` and `zstd`
also in `if`):

| Directive | Default | Meaning |
|---|---|---|
| `gzip`, `brotli`, `zstd on \| off;` | `off` | Enable the coding. |
| `gzip_types`, `brotli_types`, `zstd_types <mime>… \| *;` | `text/html` | Types to compress; `text/html` is always included. With `*`, types that are already compressed (images except SVG/ICO/BMP, audio, video, fonts in WOFF, archives) are still skipped. |
| `gzip_comp_level <1-9>;`, `brotli_comp_level <0-11>;`, `zstd_comp_level <1-19>;` | `1`, `6`, `3` | Level (variables allowed; out-of-range values are clamped). |
| `gzip_min_length`, `brotli_min_length`, `zstd_min_length <bytes>;` | `20` | Responses with a smaller `Content-Length` are not compressed. |
| `gzip_proxied off \| any …;` | `off` | Requests with `Via` (coming through another proxy) are compressed only with `any`; applies to every coding. |
| `gzip_vary on \| off;` | `off` | Add `Vary: Accept-Encoding`. When `brotli` or `zstd` is enabled the header is always added. |

`brotli_window`, `brotli_buffers` and `zstd_buffers` are accepted, no effect.

**Negotiation.** The client's `Accept-Encoding` is parsed with its q-values (RFC 9110 §12.5.3): a coding with
`q=0` is refused, `x-gzip` counts as `gzip`, `*` stands for every coding not listed. Among the enabled codings the
one with the highest q-value wins; on a tie the order is **br, zstd, gzip**. `identity` (or no acceptable coding)
leaves the response as it is. The variable `$edge_accept_encoding` gives the best coding the client accepts
(`br`, `zstd`, `gzip` or empty) whether or not compression is enabled — useful in a cache key.

**When a response is compressed.** Status 200, 403 or 404; not a `HEAD` request; HTTP/1.1 or later; the type is
listed; the length (when known) reaches the minimum; the response has no `Content-Encoding` yet (an upstream that
already compressed is never compressed again) and no `Cache-Control: no-transform`. The compressed response drops
`Content-Length` (chunked or HTTP/2 framing) and `Accept-Ranges`, and a strong `ETag` becomes weak (`W/"…"`).
Every response that could have been compressed carries `Vary: Accept-Encoding` (when `gzip_vary on` or another
coding is enabled), also when this client got the uncompressed body, so that shared caches keep the variants apart.

Compressed variants of static files are kept in a 64 MiB in-memory cache (variants up to 2 MiB, per file,
coding and level) so a file is compressed once per modification. Counters:
`hitechcloud_edge_compressed_responses_total{coding}` and `hitechcloud_edge_gzip_variant_total{result}`.

## Micro-cache and encodings

A cached response keeps the `Content-Encoding` it was stored with. The cache only answers with an entry whose
encoding the client accepts; otherwise the request goes to the upstream as a miss. To keep one entry per
encoding, put the negotiated coding in the key:

```
proxy_cache_key "$scheme$host$request_uri$edge_accept_encoding";
```

## Precompressed files

Build tools can write `app.js.br`, `app.js.zst` and `app.js.gz` next to `app.js`. With

```
location /assets/ {
    precompressed br zstd gzip;
}
```

a request for `/assets/app.js` is answered with the best file the client accepts (q-values, then the order of
the directive) that exists. The response has the `Content-Type` of the original file, `Content-Encoding` and
`Vary: Accept-Encoding`, no `Accept-Ranges`; the original is used for `Range` requests and for clients that accept
no listed coding. `precompressed off;` disables an inherited setting; `zst` is an alias of `zstd`.

The classic forms are equivalent: `gzip_static on;`, `brotli_static on;`, `zstd_static on;` (`always` behaves like
`on`). Dynamic compression never compresses a precompressed answer again.

## Directory listings (autoindex)

```
location /downloads/ {
    autoindex on;
    autoindex_format html;      # or json
    autoindex_exact_size off;   # 1.2K, 3.4M instead of bytes
    autoindex_localtime on;     # local time instead of UTC
}
```

A request for a directory without an `index` file is answered with a listing: directories first, then files,
sorted by name; names starting with `.` are hidden; at most 10 000 entries. Names are HTML-escaped and
percent-encoded in links, so a file name cannot inject markup. The JSON format is an array of
`{"name", "type": "directory"|"file", "mtime" (RFC 7231 date), "size" (files only)}`. Only `GET` and `HEAD` are
answered (others: 405).

## Conditional and range requests on static files

Static files carry `ETag` and `Last-Modified` and answer:

- `If-None-Match` (weak comparison) and `If-Modified-Since` with 304;
- `If-Match` and `If-Unmodified-Since` that do not match with **412**;
- `Range` with `If-Range`: the range (206) when the `If-Range` value is the current strong `ETag` or exactly the
  `Last-Modified` date, otherwise the whole file (200) — a client resuming a download never mixes two versions.
