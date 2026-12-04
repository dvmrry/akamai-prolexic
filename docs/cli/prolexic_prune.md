## prolexic prune

remove expired entries from the desired file (offline)

### Synopsis

Removes every entry whose expiry has passed from the named aliases, or from every alias, and rewrites the desired file in canonical form. An entry expires the day after its expires date. plan only warns about an expired entry; prune is how the expiry takes effect, through the usual review, plan and apply. Offline validation runs first; on any error, such as an alias the prune would empty, nothing is written. With nothing expired, nothing is written and the exit is 0.

```
prolexic prune --file F [<alias>...] --ticket T [flags]
```

### Examples

```
  prolexic prune --file desired.json --ticket SEC-124
  prolexic prune --file desired.json block-v4 --ticket SEC-124
```

### Options

```
      --file string         the desired file (required)
  -h, --help[=true|false]   help for prune
      --ticket string       the ticket authorising the change (required)
```

### Options inherited from parent commands

```
      --account-key string     accountSwitchKey, overriding the credentials' account_key ($PROLEXIC_ACCOUNT_KEY)
      --ca-bundle string       PEM file of extra root CAs to trust, e.g. a TLS-inspecting proxy's (); verification is never turned off
      --edgerc string          EdgeGrid credentials file (default ~/.edgerc; $PROLEXIC_EDGERC)
      --format string          output format: json (the default), text for people, or auto (text on a terminal, else json) ($PROLEXIC_FORMAT) (default "json")
      --section string         credentials section for reads ($PROLEXIC_SECTION) (default "default")
      --write-section string   credentials section for writes; only apply uses it ($PROLEXIC_WRITE_SECTION) (default "write")
```

### SEE ALSO

* [prolexic](prolexic.md)	 - A CLI for Akamai Prolexic

