# touring-network-gear-config-files

Repository for storage of configuration files relating to BTS's touring network infrastructure (Cisco switches, APs, etc.)

## Configuration validation

GitHub Actions runs [static config checks](scripts/config_lint.py) and FW26
switch/VLAN assertions from [event_assertions.json](validation/event_assertions.json)
on pull requests and pushes to `main`. The baseline checks config structure,
VLAN references, HP untagged-port conflicts, management identities, eligible
access ports, and whether event VLANs are present on at least one configured
trunk per Cisco rack switch. Endpoints are not tied to fixed ports.

A separate Batfish job parses the six Cisco rack-switch configs and checks that
the expected VLANs appear in Batfish's model. It also builds an inferred
FW26 topology from [reachability_topology.json](validation/reachability_topology.json),
adds one synthetic probe endpoint per required non-management VLAN on each
switch, and checks same-VLAN ICMP echo reachability from modeled endpoints
(synthetic probes and switch management SVIs). On pull requests it compares
modeled reachability with the base branch and reports behavior changes for
review; these cross-VLAN differences are informational, not an assertion that
the baseline policy is correct. Interface/link failure simulation remains
deferred.

The link mapping assumes that interfaces 43/45 connect to the first peer and
44/46 to the second, with A-to-A and B-to-B pairing. The sanitized
[router proxy](validation/router_proxy.cfg) models the FW26 gateway VLANs and
relevant inbound policies in Cisco IOS syntax because Batfish does not model
EdgeOS directly. Neither the inferred topology nor the proxy is a live-device
or exact hardware simulation. WAN/Internet, DHCP lease state, and devices
without configs are outside this model. The raw router archive is not used by
CI.

Run the dependency-free checks locally with:

```text
python scripts/config_lint.py
python -m unittest discover -s tests -v
```

The Batfish job requires Docker and the pinned client in
`requirements-batfish.txt`; the workflow runs it in a containerized service.
Run it locally with `BATFISH_HOST` set to a reachable Batfish service and
`BATFISH_BASELINE_DIR` set to a checkout of the comparison branch to enable
differential reachability.
