# JSON

`zonewant check --json` writes one document. Fields are added, never renamed or removed, within a major version. Text for people is not a contract.

| Field | Type | Means |
|---|---|---|
| `zone` | string | The zone, as a name with a final dot |
| `result` | string | `equal`, `different` or `not_checked`. The exit codes are 0, 1 and 3 |
| `intercepted` | string | Empty, or why the network is thought to answer in the place of the name servers. Then `findings` is empty |
| `servers` | list | One entry for each address that was asked |
| `servers[].name` | string | The name server, with its address when it has several |
| `servers[].address` | string | Address and port |
| `servers[].status` | string | `answered`, `does not serve the zone`, `no answer`, `not authoritative` or `failed` |
| `servers[].reason` | string | Why, when the status is not `answered` |
| `servers[].in_parent` | bool | The parent zone names this server. False when the parent could not be seen |
| `servers[].in_zone` | bool | A server of the zone names it |
| `servers[].serial` | number or null | The serial of the SOA record |
| `findings` | list | What differs |
| `findings[].kind` | string | `missing`, `extra`, `different`, `delegation`, `glue` or `lame` |
| `findings[].name`, `findings[].type` | string | The record. The name has a final dot |
| `findings[].servers` | list | The servers it holds for |
| `findings[].on_all_servers` | bool | Every server that answered is in `servers` |
| `findings[].missing`, `findings[].extra` | list | Values that the file wants and the servers lack, and values that the servers have and the file lacks. Each has `type`, `text` and `id` |
| `findings[].detail` | string | For example `the name does not exist`, or `the same as the wildcard *.example.test` |
| `not_asked` | list | What was not asked: names that are not in the file, the other types, and more |
| `parent_seen` | bool | False when the servers that were asked hold the parent zone too, so that the list of the parent could not be seen |
| `questions_per_server` | number | How many questions each server was asked |
| `records` | object | `wanted`, `as_wanted`, `differing`, `not_checked` and `as_wanted_on_servers_reached`: how many records of the file, and how many were as wanted on every server that answered, also when other servers did not |
| `not_checked` | list | What could not be checked, one text each |
| `warnings`, `notes` | list | Faults in the file such as a missing final dot, and facts such as different serials. They never change the exit code |
| `not_compared` | object | `dnssec_records`, `records_below_delegations`, `ignored_by_rules`, `soa` and `ttl` |
| `extra_records` | string | Always the sentence that records under other names can only be found by name |
| `name_servers_looked_up` | bool | False when `--server` was used |

A TXT value in `text` is cut after its first characters unless `--show-txt` is given. `id` is the same for equal values, so that two values that start alike can be told apart without showing them.
