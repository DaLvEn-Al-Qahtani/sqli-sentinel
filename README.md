# sqli-sentinel

Heuristic **SQL-injection indicator** scanner. Uses error-based signatures and boolean-based differential responses to flag parameters that *behave* like they may be injectable.

It is a detector, **not** an exploit tool: it does not extract data, dump tables, or run `UNION`/stacked queries. It injects a single quote and a pair of `AND '1'='1'` / `AND '1'='2'` probes and compares responses.

## Install
```bash
pip install -r requirements.txt
```

## Usage
```bash
python sqli_sentinel.py "https://site.example/item?id=1"
```

## Example
```
[VULN] 'id':
       - error-based: Database error message triggered by a single quote
```

Recognizes MySQL, PostgreSQL, MSSQL, Oracle, and SQLite error signatures, plus boolean-based response divergence.

## Scope & ethics
Authorized targets only. Heuristic results need manual confirmation before reporting.

MIT licensed.
