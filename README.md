# ABAC Analytics

The `abac` CLI runs a multi-tenant analytics demo with Python 3.10+ and the standard library. Run it from the repository root.

```sh
python -m abac demo
python -m abac query ravi finance_summary
python -m abac query ravi finance_summary --unmanaged-network
python -m abac query jules sales_summary --tenant northstar
python -m abac audit
python -m unittest discover -s tests -p test_abac.py -v
```

| Persona | Attributes | Example outcome |
| --- | --- | --- |
| Maya, sales analyst | Northstar, US, sales, internal clearance | Reads Northstar US sales. Finance is denied. |
| Ravi, finance analyst | Northstar, EU, sales and finance, restricted clearance | Reads Northstar EU finance from a managed network. The same request is denied from an unmanaged network. |
| Jules, external partner | Harbor, US, sales, internal clearance, external affiliation | Reads Harbor US sales. Finance and Northstar requests are denied. |

The [policy decision point](abac/policy.py) evaluates subject entitlements, clearance, affiliation and tenant against the table's domain, classification and sharing setting, the requested action and tenant, and the network context. The policy denies access unless every applicable check passes. The [data access layer](abac/store.py) resolves the table and its columns through a fixed catalog and binds the subject's tenant and region to indexed SQL filters. The request can select a tenant but cannot supply its own region or SQL.

The audit log defaults to `data/abac_audit.sqlite3`. Use `--audit-db PATH` before the subcommand to choose a different file. `audit` prints the latest 50 decisions, newest first, as JSON Lines. Each decision records the request ID, UTC time, policy version, evaluated attributes, outcome and reason. The audit transaction commits before analytics SQL runs. `query` exits with code `0` for an allow, `1` for a denial, and `2` for a storage or command-line error. A denial displays a request ID that an operator can match to the audit reason.

The CLI simulates authenticated identities and managed network status using fixtures, and the analytics tables are recreated in memory on each run. In a deployment, call the data layer from a service that obtains identity attributes from a verified session and network context from trusted infrastructure. Restrict direct analytics database access to the service and audit log access to authorized operators.
