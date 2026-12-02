# Container: conflux as an image

`ghcr.io/veil-net/conflux` runs an [ephemeral](ephemeral.md) anchor in a container: one run
in the foreground, its credential in memory alone, nothing written and nothing registered, and
nothing of it left when the container stops.

```console
$ docker run --rm --cap-drop ALL --cap-add NET_ADMIN --device /dev/net/tun \
    ghcr.io/veil-net/conflux up --ephemeral --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
```

## What is in it

The released conflux for the platform, `linux/amd64` or `linux/arm64`, as
[install.md](install.md) would install it, with the anchor pair that release embeds. Nothing is
compiled for the image: it is made from the release's own assets, after each is checked against
the release's `SHA256SUMS` and the build-provenance attestation of the workflow that published
it. Beneath it is Debian (`trixie-slim`) with `ca-certificates`, for the API's TLS, and
`nftables`, for a node that forwards for a subnet or an exit.

| Tag | What it is |
|---|---|
| `latest` | the `latest` release: what `docker pull ghcr.io/veil-net/conflux` takes |
| `1.2.1`, … | that version, moved only if that version is released again |
| `dev-latest` | the newest dev build, whose anchor is pinned to the dev tree: run it with `--api https://api-dev.veilnet.com.au` |

A tag moves to each newer image; the digest is what to pin. Each image is attested:

```console
$ gh attestation verify oci://ghcr.io/veil-net/conflux:latest --repo veil-net/conflux
$ docker run --rm ghcr.io/veil-net/conflux version
```

## Running it

`up --ephemeral` and `proxy --ephemeral` are what the image is for. A plain `up` or `proxy`
saves an identity and registers a boot service, which a container has neither the disk nor the
init system for: a machine that keeps its place on the overlay installs conflux on the host.

**Publish a service, with nothing granted.** Userspace mode asks the kernel for nothing, so it
runs as any user, with every capability dropped and a read-only root, given a writable `/tmp`
for its socket. Started in the application's network namespace, `127.0.0.1` is the
application:

```console
$ docker run -d --name app my-app
$ docker run --rm --network container:app --user 65534:65534 --cap-drop ALL \
    --read-only --tmpfs /tmp \
    ghcr.io/veil-net/conflux proxy --ephemeral --taint TAINT 8080=127.0.0.1:3000
```

**Join with an interface.** A TUN needs `CAP_NET_ADMIN` and the TUN device, and nothing else:

```console
$ docker run --rm --cap-drop ALL --cap-add NET_ADMIN --device /dev/net/tun \
    ghcr.io/veil-net/conflux up --ephemeral --taint TAINT --ipv4 10.128.0.9/24
```

The interface is the container's, so another container reaches the overlay through it with
`--network container:NAME`. Where the container has no IPv6 the interface can hold only an
IPv4, and the run asks for one: `--ipv4 ADDRESS`, as above.

**Hand it a credential.** An issued credential goes in on stdin, never as an argument, since a
container's command line is anyone's to read with `docker inspect`:

```console
$ fetch-credential | docker run -i --rm --cap-drop ALL --user 65534:65534 \
    --read-only --tmpfs /tmp \
    ghcr.io/veil-net/conflux proxy --ephemeral --manifest - 8080=127.0.0.1:3000
```

**Stop it** as any container is stopped. `docker stop` sends SIGTERM, on which anchord closes
its anchor and takes its interface down, and the run says that nothing of it remains. A
`docker kill` ends anchord with conflux, and nothing of the run outlives the container.

`conflux status` and the anchorctl pass-through reach the run from inside the container:
`docker exec NAME conflux status`, `docker exec NAME conflux peers`.

## What each run needs from the host

| Run | Give the container |
|---|---|
| `proxy --ephemeral` | nothing: any user, `--cap-drop ALL`, a read-only root with `--tmpfs /tmp` |
| `up --ephemeral` | `--cap-add NET_ADMIN --device /dev/net/tun` |
| `--observe` on either | `--cap-add NET_RAW` as well, and root ([observe.md](observe.md)) |
| `--subnet` or an exit | forwarding on before it starts, since a container cannot write `/proc/sys`: `--sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1` ([modes.md](modes.md)) |

What anchord runs as follows from what the container was given
([security.md](security.md#what-anchord-runs-as)). Started as root with Docker's default
capabilities, conflux makes its `conflux-ephemeral` account and runs anchord as it, with
`CAP_NET_ADMIN` alone for a TUN and nothing in userspace. With `--cap-drop ALL` it cannot
drop to an account, and anchord runs as the container's user with what the container
holds; as `--user`, it runs as that user. Where `/dev/net/tun` opens only for root, as on
some hosts, a TUN's anchord stays root. Either way it never holds more than the container
gave it, and the run's first lines say which it is.

## How the image is made

`container/Dockerfile`, by `.github/workflows/image.yml`, only when asked: `release.yml`
calls it after it publishes, for that channel's tags, and a hand-run on `main` makes the image
of a release already published (`gh workflow run image.yml --ref main -f release=latest`). It
pushes by digest, runs `conflux version` on each platform's image to check it carries the build
asked for, attests it, and only then tags it. CI builds the same Dockerfile from its own
`dist/` and runs both ephemeral modes in it against the live API (`make container-test`,
[testing.md](testing.md)).
