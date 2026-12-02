# Dashboards

Four Grafana dashboards (import each JSON file; they ask for the ClickHouse and Prometheus data sources):

| File | Question |
|---|---|
| tripwire-sensitive-flow.json | what left, to where, in which class; what was blocked |
| tripwire-shadow-report.json | what monitor and shadow rules would have done |
| tripwire-injection.json | which tool introduced an injection and what left afterwards |
| tripwire-lineage-health.json | the lineage pipeline: emitted, dropped, failed, depth |

**Not validated here.** The SQL uses the ClickHouse data source's macros (`$__timeFilter`, `$__timeInterval`) and the JSON
follows the Grafana 10 dashboard schema, but no Grafana or ClickHouse instance was available to load them. Treat them as a
starting point and check each panel on the rig. The same questions are available from the command line:
`twctl lineage exfil|injection|forward|backward|session|tag`.
