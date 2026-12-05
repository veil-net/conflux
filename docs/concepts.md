# Concepts

Five words appear in conflux's output. This page defines them once and then links out
to [anchor's documentation](https://github.com/veil-net/anchor/tree/main/docs), which
describes the mechanism rather than the wrapper.

## An anchor is an identity

An anchor's name *is* its public key. The AnchorID conflux prints —
`anchor6btpa3gn6w4stipba4hekzho7…` — is derived from a 32-byte seed, and so is the
overlay IPv6 address beside it. Nothing assigns either; they fall out of the key.

Two consequences run through everything else. The address is stable for as long as the
seed survives, which is why conflux enrols exactly once. And the address cannot be
changed, which is why losing the seed loses the machine's place on the network rather
than merely inconveniencing it. See [credentials.md](credentials.md).

## A realm is admission control

A realm is a root key and a credential per member. An anchor presents a chain proving
it descends from the root, and the chain is checked during the TLS handshake — before
any data. Membership is not a list on a server; it is a signature.

conflux enrols into VeilNet's public realm. The credential is issued for thirty days
and renewed automatically.

**Or into somebody else's.** A realm can delegate: one root hands a realm to another
key, which may hand one on again. So an operator running a self-hosted guardian holds
their own realm root, admits their own machines, and carves sub-realms beneath it — and
a machine in one of those is provisioned by `conflux enrol` rather than by enrolling
itself, because their control plane serves no enrolment route.

Two consequences of the tree are worth carrying around. **Data never leaves one realm**:
an anchor in a realm above yours can carry your traffic and cannot read it or send you
any, which is also what lets two realms reuse one address range. And **a lapsed
delegation cuts rather than revokes**: a realm separated from the tree above it goes on
connecting, relaying and exchanging data within itself, admitted by its own root. See
anchor's [hierarchy](https://github.com/veil-net/anchor/blob/main/docs/hierarchy.md) and
[credentials.md](credentials.md).

## Overlay addresses are derived, not assigned

Every anchor has an IPv6 address computed from its identity and its realm. It needs no
coordination and cannot collide.

IPv4 is different, and that is why conflux asks. Thirty-two bits is too small to
derive collision-free, so a machine's IPv4 is *operator-assigned*, and it never reaches
the overlay: anchor translates everything sent from it into IPv6 from the derived
address. So nothing needs to arbitrate it — two machines may share one, and each gets
its own replies. A private address is advertised and peers reach the machine at it; a
length (`10.128.0.7/24`) routes the rest of that range to the peers answering there.
See anchor's [ipv4.md](https://github.com/veil-net/anchor/blob/main/docs/ipv4.md).

Blank is a valid answer, and conflux remembers it. The realm works without IPv4 at all.

## Taints

A taint is a compartment label, and it is the whole of who can reach a machine.

**The rule is containment, not overlap.** Two anchors in one realm may exchange data
only if one of them carries every taint the other does. This is worth reading twice,
because "they share a taint" is not the rule and the difference matters:

| A carries | B carries | Can they exchange data? | Why |
|---|---|---|---|
| `{x}` | `{x}` | yes | each set contains the other |
| `{x}` | `{x, y}` | yes | A's set is contained in B's |
| `{x, y}` | `{x, z}` | **no** | neither contains the other, despite sharing `x` |
| `{x}` | `{y}` | no | neither contains the other |
| none | `{x}` | no | an anchor with none carries the default compartment's tag, which `{x}` does not contain |

Everything else still works across a taint boundary: two separated anchors still
connect, still bootstrap from each other, still relay for each other. What they cannot
do is exchange data. It is a blast-radius control inside a realm that has already
decided everyone in it is a member — not a tenant boundary. The hard boundary is the
realm.

Three practical corollaries:

- **Three machines with three generated taints are three disconnected machines.** The
  taint has to be shared deliberately; nothing propagates it. And since a credential's
  taints are fixed when it is issued, putting them together afterwards means drawing new
  identities for all but one.
- **A hub with `{a}` and spokes with `{a,b}` and `{a,c}` works as a hub.** The hub
  reaches both spokes and the spokes cannot reach each other. That is the arrangement
  containment exists to express, and it is a feature.
- **Two machines with `{office,laptop}` and `{office,desktop}` cannot talk**, which
  surprises people. If you want both reachable from each other, give them the same
  set.

`conflux status` prints the taints this machine's credential grants, and `conflux peers`
lists only the peers this machine can exchange data with, counting the rest on stderr.
`conflux peers -all` lists every peer with a `DATA` column: `yes`, `blocked` where the taints
keep two machines apart, `waiting` while they are still being compared, and `-` for another
realm. That is the only signal you will get, and it is the first thing to look at when two
machines are up and cannot see each other.

### Granted at enrolment

An anchor does not claim its taints; its issuer grants them. The enrolment asks for a
set, the credential that comes back commits to it, and anchor starts the identity under
no other. A renewal restates the set and cannot change it, so a machine's taints are
decided once, at enrolment, for the life of its identity: a different set is a new
identity, with a new AnchorID and a new overlay address — `conflux reset --yes`, then
`conflux up --taint`. See [credentials.md](credentials.md#taints-are-the-credentials).

The realm can still move a running machine. A member whose credential grants the
`taint` capability can send another a Taints order, which anchor keeps and reapplies at
each start; an alpha credential grants that capability to nobody. See
[commands.md](commands.md#realm-control).

### Why conflux generates one

An anchor with no taints is not exempt from the rule. It carries the realm's **default
compartment**, a real derived tag that every other unconfigured anchor in the realm also
carries. So "no taint" does not mean "no restriction"; it means "in the commons, with
every stranger who also left it blank".

That is the right default for the realm conflux enrols into, which exists to let any
device reach any other, and the wrong default for somebody joining two of their own
machines. So the first `conflux up` of a network mints a taint,
`brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf` — twenty-six symbols, about 128 bits, from an
alphabet with no `i`, `l`, `o`, `0` or `1`, because it gets read off one screen and
typed into another — enrols in it, and prints it. Every other machine passes it with
`--taint` and is issued a credential in it too.

Taint names are not secret: anybody may ask the API for a credential in any name, and
the tag is derived from a public root id, so any member can compute the tag for a name
it can guess. A taint is as private as it is hard to guess. A generated one is
unguessable, which is the whole of the protection it provides. `prod` is not.

conflux never asks the alpha realm for no taint. A group that wants to share one
compartment without a generated name agrees on a name and passes it, `--taint office`,
knowing that anybody who guesses it can be issued a credential in it too.

## What conflux decides, and what anchor decides

conflux decides: which mode, which taints to ask for at enrolment, which IPv4, which
subnets or proxies, whether the machine is an exit, what it reaches the realm over and
how (an uplink, a port, low latency, LAN discovery, a bootstrap override), whether the
observer runs and what it watches, where telemetry goes, where the files live, and when to
renew. That is the whole list, and it
is what the configuration file holds.

anchor decides everything else — every packet, every route, every credential check,
every peer. When something goes wrong on the wire it is anchor's documentation that
describes it.

| Read | For |
|---|---|
| [anchor: realm.md](https://github.com/veil-net/anchor/blob/main/docs/realm.md) | taints, compartments, and the derivation |
| [anchor: identity.md](https://github.com/veil-net/anchor/blob/main/docs/identity.md) | what an identity is and how it is stored |
| [anchor: overlay.md](https://github.com/veil-net/anchor/blob/main/docs/overlay.md) | how addresses are derived |
| [anchor: architecture.md](https://github.com/veil-net/anchor/blob/main/docs/architecture.md) | the whole design |
| [anchor: operations.md](https://github.com/veil-net/anchor/blob/main/docs/operations.md) | the operator's manual for anchorctl itself |
