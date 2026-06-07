# Hammer-CTF

Brute-force payload for the **Hammer** CTF challenge.

Async tool that tries every 4-digit recovery code (`0000`-`9999`) against a
`reset_password.php` endpoint. It rotates a spoofed client IP across several
common proxy headers on each request to get past IP-based rate limiting, which
is part of the intended solution path for this challenge.

> For use against authorized CTF targets and lab environments only.

## Requirements

- Python 3.8+
- [`aiohttp`](https://pypi.org/project/aiohttp/)
- [`rich`](https://pypi.org/project/rich/)

```bash
pip install -r requirements.txt
```

## Usage

```bash
python Brute_force.py
```

You will be prompted for:

| Prompt           | Description                                  | Default |
|------------------|----------------------------------------------|---------|
| Target IP        | IP/host of the challenge box                  | -       |
| Port             | HTTP port of the target                       | `1337`  |
| PHPSESSID cookie | Session cookie tied to the reset-password flow | -       |

On success the matching recovery code is printed.

## Tuning

Edit the constants at the top of `Brute_force.py`:

| Constant            | Meaning                                              |
|---------------------|------------------------------------------------------|
| `FAIL_MARKER`       | Text that marks a wrong code. A response missing it is treated as the hit. |
| `RATE_LIMIT_MARKERS`| Strings that signal the server is throttling us.     |
| `CONCURRENCY`       | Number of in-flight requests. Lower it if throttled. |
| `PER_REQUEST_DELAY` | Optional delay before each request, in seconds.      |
| `BACKOFF_SECONDS`   | Base back-off applied when rate limited.             |
| `MAX_RETRIES`       | Retries per code while rate limited.                 |

If nothing matches, double-check `FAIL_MARKER` and the hidden `s` form field
(currently `179`) against the actual challenge response.
