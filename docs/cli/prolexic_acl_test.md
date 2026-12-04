## prolexic acl test

test packets against an ACL version's rules, or rules of your own (nothing is changed)

### Synopsis

Evaluates an ACL version's rules (default: production) against simulated packets with the ACL analyzer and reports each packet's verdict and the rule that decided it. The rules tested are those of the packets' IP family, renumbered from 1 for the analyzer and mapped back to their real indexes in the output. With --rules FILE it tests the rules in that file instead, one per line in evaluation order (blank lines and lines starting with # are skipped), so a rule can be tried before it exists in any version. Give one packet with --src and --dst, or up to 5 with --packets FILE (a JSON array of packets in the analyzer's shape).

```
prolexic acl test [flags]
```

### Examples

```
  prolexic acl test --src 192.0.2.10 --dst 198.51.100.5 --proto tcp --dport 443
  prolexic acl test --version 8 --packets packets.json
  prolexic acl test --rules proposed.acl --src 192.0.2.10 --dst 198.51.100.5
```

### Options

```
      --dport int                  destination port (tcp, udp)
      --dst string                 destination IP address
      --established[=true|false]   the packet belongs to an established TCP connection
      --flags strings              TCP flags present, comma-separated: fin, syn, rst, psh, ack, urg, ece, cwr
      --fragment[=true|false]      the packet is an IP fragment
  -h, --help[=true|false]          help for test
      --icmp-code int              ICMP code (icmp)
      --icmp-type int              ICMP type (icmp)
      --length int                 packet length in bytes
      --packets string             JSON array of up to 5 packets in the analyzer's shape (instead of the packet flags)
      --proto string               protocol: ip, ipv4, ipv6, icmp, igmp, ipinip, tcp, igrp, udp, gre, esp, ahp, eigrp, ospf, nos, pim (default "ip")
      --rules string               file of rules to test instead of an ACL version's, one per line in evaluation order
      --sport int                  source port (tcp, udp)
      --src string                 source IP address
      --ttl int                    IP time to live, 1-255
      --version int                ACL version number (default: the version in production)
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

* [prolexic acl](prolexic_acl.md)	 - ACL versions, rules and deployment

