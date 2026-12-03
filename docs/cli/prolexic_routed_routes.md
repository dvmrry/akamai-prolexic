## prolexic routed routes

routes announced to Akamai per customer name

```
prolexic routed routes [flags]
```

### Options

```
      --customer strings    customer name to query; repeatable or comma-separated (default: every in-use name)
  -h, --help[=true|false]   help for routes
      --prefix string       only routes for exactly this prefix (a bare address means /32 or /128)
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

* [prolexic routed](prolexic_routed.md)	 - Routed BGP sessions, routes and tunnel health

