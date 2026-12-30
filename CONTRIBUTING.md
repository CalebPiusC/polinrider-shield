# Contributing to PolinRider Shield

Contributions are welcome — especially new verified IOCs, structural detection improvements, false-positive fixes, and OS platform improvements.

## Core Principles

1. **Zero third-party runtime dependencies.** Everything in `src/polinrider_shield/` must use only the Python 3.9+ standard library.
2. **Defanged / fragment-assembled IOCs.** Never commit raw literal malware strings that would trigger signature rules or AV tools. Assemble markers from string fragments in `src/polinrider_shield/iocs.py` and in tests.
3. **Self-scan must stay clean.** Running `polinrider-shield scan . --no-ignore` and `polinrider-shield history . --fail-on-any --no-ignore` must always pass with zero findings.
4. **Every rule change needs tests.** Add both positive (detection) and negative (false-positive safety) tests in `tests/`.

## Local Development

```bash
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield

# Editable install (no external deps needed)
python3 -m pip install --no-deps --no-build-isolation -e .

# Run the full test suite
python3 -m unittest discover -s tests -v

# Dogfood self-scan
polinrider-shield scan . --no-ignore
polinrider-shield history . --fail-on-any --no-ignore
```

## Adding New IOCs

- Add built-in indicators in `src/polinrider_shield/iocs.py` using `_b(...)` / `_s(...)` fragment assembly.
- Include a brief note in your PR describing the campaign/sample source or behavior.
- Or test locally first with a custom IOC file:

```json
{
  "packages": ["example-bad-package"],
  "domains": ["bad-bootstrapper.vercel.app"],
  "c2_ips": ["203.0.113.10"],
  "payload_patterns": ["custom_marker_[0-9]+"],
  "process_patterns": []
}
```

```bash
polinrider-shield scan . --iocs ./my-iocs.json
```
