# proxy-env-doctor

Zero-dependency Python CLI that inspects your proxy environment variables
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and lowercase variants)
and flags common mistakes:

- missing or unusual URL scheme
- plaintext passwords embedded in the proxy URL (always shown redacted)
- uppercase/lowercase variables that disagree with each other
- `NO_PROXY` entries written as URLs instead of bare hosts

It can also tell you whether a specific host would bypass the proxy,
including suffix matching and CIDR entries in `NO_PROXY`.

## Usage

```bash
python3 proxy_env_doctor.py
python3 proxy_env_doctor.py --host intranet.example.com
```

Exit code is `1` when issues are found, so it drops into CI or shell profiles.

## License

MIT
