# iocs/

Indicators in one of two forms:

- `<set>.csv` normalised CSV with header
  `type,value,source,first_seen,last_seen,confidence,context,attack_technique_ids`
  where `type` is one of `sha256`, `md5`, `sha1`, `domain`, `ip`, `url`,
  `email`, `mutex`, `registry`, `filename`, `user_agent`, `cert_sha256`.
- `<set>.json` a STIX 2.1 bundle (`type: bundle`, `objects: [indicator, ...]`).

Values are stored raw here (not defanged); defang only in markdown reports.
Confidence is `low`, `medium`, or `high`. `source` names the tool, feed,
or finding id the indicator came from.
