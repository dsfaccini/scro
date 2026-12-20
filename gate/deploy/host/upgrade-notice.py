#!/usr/bin/env python3
"""Keep the installed agent port answering while Compose replaces its services."""

import base64
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

STATE = Path("/run/scro-host/upgrade-notice")
NAME = "scro-upgrade-notice"
PORT = 8080
CONTAINER_USER = "65532:65532"
AGENT = "scro.agent"
ROUTE = "SCRO-UPGRADE-NOTICE"


def run(*args, stderr=None):
    return subprocess.check_output(args, text=True, timeout=60, stderr=stderr)


def inspect(*args):
    container, = json.loads(run("docker", "inspect", *args))
    return container


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def firewall(family, table, *args, stderr=None):
    tool = "iptables" if family == 4 else "ip6tables"
    return run(tool, "-w", "-t", table, *args, stderr=stderr)


def rules(family, table, chain):
    return [
        shlex.split(line)[2:]
        for line in firewall(family, table, "-S", chain).splitlines()
        if line.startswith("-A ")
    ]


def chain_rules(family, table):
    chains = {}
    for line in firewall(family, table, "-S").splitlines():
        action, chain, *rule = shlex.split(line)
        if action == "-A":
            chains.setdefault(chain, []).append(rule)
    return chains


def value(rule, option):
    return rule[rule.index(option) + 1] if option in rule else None


def endpoint(address, port):
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def container_addresses(network):
    return {4: network["IPAddress"], 6: network["GlobalIPv6Address"]}


def snapshot(container, mode):
    networks = container["NetworkSettings"]["Networks"]
    require(len(networks) == 1, "the installed proxy must use one Compose bridge")
    network, = networks.values()
    network_id = network["NetworkID"]
    require(inspect(network_id)["Driver"] == "bridge", "the installed proxy must use a Docker bridge")
    env = dict(value.split("=", 1) for value in container["Config"]["Env"])
    require(env.get("SCRO_PROXY_AGENT_HOST") in (AGENT, f"{AGENT}:443"), "the installed proxy must serve scro.agent")
    require(env.get("SCRO_PROXY_PROXY_ADDR", ":8080").rsplit(":", 1)[-1] == str(PORT),
            "the installed proxy must listen on port 8080")
    tls = env.get("SCRO_PROXY_PROXY_TLS", "true")
    require(tls in ("1", "t", "T", "true", "TRUE", "True", "0", "f", "F", "false", "FALSE", "False"),
            "the installed proxy scheme is unknown")
    plain = tls in ("0", "f", "F", "false", "FALSE", "False")
    proxy_hosts = (env.get("SCRO_PROXY_PROXY_HOSTS") or urlsplit(env["SCRO_PROXY_VAULT_ORIGIN"]).hostname).split(",")
    ports = container["NetworkSettings"]["Ports"].get("8080/tcp")
    require(ports and {port["HostPort"] for port in ports} == {"8080"},
            "the installed proxy must publish port 8080")
    bindings = sorted({port["HostIp"] for port in ports})
    if mode == "tailnet":
        tailnet, *_ = run("tailscale", "ip", "-4").splitlines()
        require(bindings == [tailnet], "the published agent address differs from the running tailnet address")
    return {
        "network": network_id, "private": {str(family): address for family, address in container_addresses(network).items()},
        "bindings": bindings,
        "plain": plain, "hosts": proxy_hosts, "mode": mode,
    }


def ca_mount(container):
    env = dict(value.split("=", 1) for value in container["Config"]["Env"])
    data = Path(env.get("SCRO_PROXY_DATA_DIR", "/data"))
    files = []
    for name in ("ca.pem", "ca.key"):
        path = data / name
        matches = [mount for mount in container["Mounts"]
                   if path.is_relative_to(mount["Destination"])]
        require(matches, f"the installed proxy does not mount {name}")
        mount = max(matches, key=lambda entry: len(entry["Destination"]))
        files.append(Path(mount["Source"]) / path.relative_to(mount["Destination"]))
    return files


def probe_addresses(installed):
    addresses = []
    for binding in installed["bindings"]:
        ip = ipaddress.ip_address(binding)
        if not ip.is_unspecified:
            addresses.append(binding)
            continue
        # Probe a published interface address as well as using Docker's
        # original destination selector. Prefer a non-loopback address.
        interfaces = json.loads(run("ip", "-j", f"-{ip.version}", "addr", "show", "scope", "global"))
        candidates = [entry["local"] for interface in interfaces for entry in interface.get("addr_info", [])
                      if not interface["ifname"].startswith(("docker", "br-", "veth"))
                      and entry.get("local") and not entry.get("tentative")]
        addresses.extend(candidates or ("127.0.0.1" if ip.version == 4 else "::1",))
    return sorted(set(addresses))


def docker_dnat(installed, family):
    private = installed["private"][str(family)]
    target = ["-j", "DNAT", "--to-destination", endpoint(private, PORT)]
    published = [
        (index, rule) for index, rule in enumerate(rules(family, "nat", "DOCKER"), 1)
        if rule[-4:] == target and "--dport" in rule and rule[rule.index("--dport") + 1] == str(PORT)
    ]
    bindings = {b for b in installed["bindings"] if ipaddress.ip_address(b).version == family}
    matched = {
        str(ipaddress.ip_interface(rule[rule.index("-d") + 1]).ip) if "-d" in rule
        else ("0.0.0.0" if family == 4 else "::") for _, rule in published
    }
    require(bindings == matched and len(bindings) == len(published) and private,
            f"the IPv{family} Docker rules differ from the installed agent bindings")
    return published


def docker_accept(family, backend):
    address = ipaddress.ip_address(backend)
    matches = [
        rule for rule in rules(family, "filter", "DOCKER")
        if value(rule, "-d") == f"{address}/{address.max_prefixlen}"
        and value(rule, "-p") == "tcp" and value(rule, "--dport") == str(PORT)
        and rule[-2:] == ["-j", "ACCEPT"]
    ]
    require(len(matches) == 1, f"could not identify the IPv{family} Docker forwarding rule for the installed proxy")
    return matches[0]


def prerouting(family):
    entries = rules(family, "nat", "PREROUTING")
    require(any(value(entry, "-j") == "DOCKER" and value(entry, "--dst-type") == "LOCAL" for entry in entries),
            f"IPv{family} traffic has no published Docker ingress")
    return entries


def check_forwarding(family, backend, alternate, docker_rule, notice_tag=None):
    # Forwarding runs after Docker's DNAT. Rules that see different addresses
    # on the two routes must keep both paths on the installed proxy.
    source, target = ipaddress.ip_address(backend), ipaddress.ip_address(alternate)
    supported = {"addrtype", "comment", "conntrack", "icmp", "icmp6", "limit",
                 "mark", "multiport", "state", "tcp", "udp"}
    policy = {}
    for table, hooks in (("filter", ["FORWARD"]), ("mangle", ["FORWARD", "POSTROUTING"])):
        chains = chain_rules(family, table)
        pending, seen = list(hooks), set()
        while pending:
            chain = pending.pop()
            if chain in seen:
                continue
            seen.add(chain)
            entries = [rule for rule in chains.get(chain, [])
                       if notice_tag is None or value(rule, "--comment") != notice_tag]
            ordered = policy[f"{table}/{chain}"] = []
            for rule in entries:
                jump = value(rule, "-j") or value(rule, "-g")
                if jump in chains:
                    pending.append(jump)
                if table == "filter" and chain == "DOCKER" and rule == docker_rule:
                    ordered.append(None)
                    continue
                for option in ("-s", "-d", "--ctreplsrc"):
                    match = value(rule, option)
                    if match is not None:
                        network = ipaddress.ip_network(match)
                        require((source in network) == (target in network),
                                f"IPv{family} {table}/{chain} matches the proxy backend address")
                matches = [rule[index + 1] for index, word in enumerate(rule) if word == "-m"]
                require(set(matches) <= supported and jump not in ("CONNMARK", "NFQUEUE", "QUEUE"),
                        f"cannot preserve an IPv{family} forwarding rule in {table}/{chain}")
                # Docker can move the ACCEPT for another container across
                # the agent port's rule as it recreates services.
                destination = value(rule, "-d")
                if not (table == "filter" and chain == "DOCKER" and jump == "ACCEPT"
                        and destination is not None and source not in ipaddress.ip_network(destination)
                        and target not in ipaddress.ip_network(destination)
                        and not (rule.index("-d") > 0 and rule[rule.index("-d") - 1] == "!")):
                    ordered.append(rule)
    require("filter/DOCKER" in policy, f"IPv{family} has no Docker forwarding path")
    return policy


def check_normal(installed, ca, addresses, mark=0):
    context = ssl.create_default_context(cafile=str(ca))
    no_sni = ssl.create_default_context(cafile=str(ca))
    no_sni.check_hostname = False
    expected_names = set(installed["hosts"])
    for address in addresses:
        for host in ([None] if installed["plain"] else [None, *installed["hosts"]]):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with socket.socket(family) as raw:
                raw.settimeout(3)
                if mark:
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark.to_bytes(4, sys.byteorder))
                raw.connect((address, PORT))
                connection = raw
                if not installed["plain"]:
                    connection = (context if host else no_sni).wrap_socket(raw, server_hostname=host)
                    if host is None:
                        names = {name for kind, name in connection.getpeercert().get("subjectAltName", []) if kind == "DNS"}
                        require(expected_names <= names, f"the proxy at {address} changed its TLS identities for clients without SNI")
                with connection:
                    connection.sendall(b"CONNECT scro.agent:443 HTTP/1.1\r\nHost: scro.agent:443\r\nConnection: close\r\n\r\n")
                    response = http.client.HTTPResponse(connection)
                    response.begin()
                    require(response.status == 407 and b"scro:" in response.read(4096),
                            f"the published proxy route at {address} did not return its token refusal")


def installed_ca(installed):
    return run("curl", "-qfsS", "--noproxy", "*", "--max-time", "3",
               f"http://{endpoint(installed['private']['4'], 8081)}/v1/ca.pem")


def check_notice(state, address):
    host = state["hosts"][0]
    scheme = "http" if state["plain"] else "https"
    ca = str(STATE / "installed-ca.pem")
    resolved = f"[{address}]" if ":" in address else address
    response = run(
        "curl", "-qsS", "--noproxy", "", "--max-time", "3",
        "--resolve", f"{host}:{PORT}:{resolved}",
        "--proxy", f"{scheme}://{host}:{PORT}", "--proxy-cacert", ca, "--cacert", ca,
        "--write-out", "\n%{http_code}", f"https://{AGENT}/v1/agent/whoami",
    )
    body, _, status = response.rpartition("\n")
    reply = json.loads(body)
    require(status == "503" and reply.get("error") == "updating" and
            reply.get("message") == f"scro is updating to {state['version']}. It will answer again shortly. Run scro vault wait.",
            f"the update notice at {address} did not answer with the expected version")


def save(state):
    temp = STATE / "state.tmp"
    temp.write_text(json.dumps(state))
    temp.replace(STATE / "state.json")


def add_rule(family, table, chain, position, rule):
    if not has_rule(family, table, chain, rule):
        firewall(family, table, "-I", chain, str(position), *rule)


def remove_rule(family, table, chain, rule):
    while has_rule(family, table, chain, rule):
        firewall(family, table, "-D", chain, *rule)


def has_rule(family, table, chain, rule):
    try:
        firewall(family, table, "-C", chain, *rule, stderr=subprocess.DEVNULL)
        return True
    except subprocess.CalledProcessError as error:
        if error.returncode != 1:
            raise
        firewall(family, table, "-S", chain)
        return False


def replace_rules(family, table, commands):
    if commands:
        tool = "iptables-restore" if family == 4 else "ip6tables-restore"
        lines = [f"*{table}"]
        for command in commands:
            lines.append(" ".join(json.dumps(arg) if any(c.isspace() or c in '"\\' for c in arg) else arg
                                  for arg in command))
        lines.extend(["COMMIT", ""])
        subprocess.run([tool, "-w", "--noflush"], input="\n".join(lines), text=True, check=True, timeout=60)


def place_rule(family, table, rule, anchor, chain="DOCKER", occurrence=0):
    for _ in range(3):
        current = rules(family, table, chain)
        position = len(current)
        if anchor is not None:
            positions = [index for index, other in enumerate(current) if other == anchor]
            if occurrence >= len(positions):
                continue
            position = positions[occurrence]
        present = [index for index, other in enumerate(current) if other == rule]
        if len(present) == 1 and present[0] + 1 == position:
            return
        deletes = [["-D", chain, *rule] for _ in present]
        position -= sum(index < position for index in present)
        replace_rules(family, table, [*deletes, ["-I", chain, str(position + 1), *rule]])
    raise RuntimeError(f"IPv{family} Docker {table} rule order kept changing")


def selector_address(family, rule):
    wildcard = "0.0.0.0/0" if family == 4 else "::/0"
    return ipaddress.ip_network(value(rule, "-d") or wildcard)


def install_redirects(state, installed=None):
    unchanged = True
    for family in state["families"]:
        entries = [entry for entry in state["redirects"] if entry["family"] == family]
        published = [] if installed is None else [rule for _, rule in docker_dnat(installed, family)]
        for entry in entries:
            address = selector_address(family, entry["match"])
            anchor = next((rule for rule in published if selector_address(family, rule) == address), None)
            if anchor is None:
                competing = any(
                    value(rule, "--dport") == str(PORT) and value(rule, "-j") == "DNAT"
                    and selector_address(family, rule).overlaps(address)
                    for rule in rules(family, "nat", "DOCKER")
                )
                require(not competing, f"IPv{family} has a live DNAT for the installed agent address")
            elif anchor[:-4] != entry["match"]:
                unchanged = False
            place_rule(family, "nat", entry["jump"], anchor)
    return unchanged


def remove_redirects(state):
    for entry in state["redirects"]:
        family, jump = entry["family"], entry["jump"]
        count = rules(family, "nat", "DOCKER").count(jump)
        replace_rules(family, "nat", [["-D", "DOCKER", *jump] for _ in range(count)])


def configure_forwarding(state):
    for family in state["families"]:
        address = state["notice"][str(family)]
        firewall(family, "nat", "-N", ROUTE)
        firewall(family, "nat", "-A", ROUTE, "-j", "CONNMARK", "--set-xmark", connmark(state))
        firewall(family, "nat", "-A", ROUTE, "-p", "tcp", "-j", "DNAT", "--to-destination", endpoint(address, PORT))


def install_forwarding(state, installed):
    for family in state["families"]:
        number = str(family)
        require(state["ingress"][number] == prerouting(family), f"the IPv{family} Docker ingress changed")
        backend = (installed or state)["private"][number]
        live_accept = docker_accept(family, backend) if installed else None
        expected = state["policy"][number]
        occurrence = 0
        if live_accept is None:
            # Docker removes the Proxy's ACCEPT while the process is down.
            # Recover its slot from the unchanged policy around that ACCEPT.
            ordered = expected["filter/DOCKER"]
            slot = ordered.index(None)
            anchor = next(iter(ordered[slot + 1:]), None)
            occurrence = ordered[:slot].count(anchor)
            expected = {**expected, "filter/DOCKER": [rule for rule in ordered if rule is not None]}
        else:
            anchor = live_accept
            expected_accept = list(state["allow"][number])
            expected_accept[expected_accept.index("-d") + 1] = value(live_accept, "-d")
            require(live_accept == expected_accept, f"the restored IPv{family} Docker forwarding selector changed")
        policy = check_forwarding(family, backend, state["notice"][number], live_accept, notice_filter_tag(state))
        require(expected == policy, f"the IPv{family} forwarding policy changed")
        allow, *drops = notice_filter(state, family)
        forward = rules(family, "filter", "FORWARD")
        first = next((rule for rule in forward if value(rule, "--comment") != notice_filter_tag(state)), None)
        for drop in drops:
            place_rule(family, "filter", drop, first, "FORWARD")
        place_rule(family, "filter", allow, anchor, occurrence=occurrence)


def install_route(state, installed):
    install_forwarding(state, installed)
    return install_redirects(state, installed)


def notice_filter(state, family):
    address = state["notice"][str(family)]
    mask = "/32" if family == 4 else "/128"
    target = ["-d", address + mask, "-p", "tcp", "-m", "tcp", "--dport", str(PORT)]
    marked = ["-m", "connmark", "--mark", connmark(state)]
    tag = ["-m", "comment", "--comment", notice_filter_tag(state)]
    allow = list(state["allow"][str(family)])
    allow[allow.index("-d") + 1] = address + mask
    result = [allow[:-2] + marked + tag + allow[-2:],
              target + ["-m", "connmark", "!", "--mark", connmark(state)] + tag + ["-j", "DROP"]]
    if state["mode"] == "tailnet":
        result.append(target[:2] + ["!", "-i", "tailscale0"] + target[2:] + tag + ["-j", "DROP"])
    return result


def notice_filter_tag(state):
    return f"{NAME}-{state['mark']:x}"


def connmark(state):
    return f"{state['mark']:#x}/0x8000ffff"


def clean(state):
    remove_redirects(state)
    for family in state["families"]:
        if state.get("notice"):
            allow, *drops = notice_filter(state, family)
            remove_rule(family, "filter", "DOCKER", allow)
            for drop in drops:
                remove_rule(family, "filter", "FORWARD", drop)
        if f"-N {ROUTE}" in firewall(family, "nat", "-S").splitlines():
            firewall(family, "nat", "-F", ROUTE)
            firewall(family, "nat", "-X", ROUTE)
    existing = run("docker", "ps", "-aq", "--filter", f"name=^/{NAME}$").strip()
    if existing:
        run("docker", "rm", "-f", existing)
    shutil.rmtree(STATE)


def start(proxy_id, version, image, mode):
    container = inspect(proxy_id)
    installed = snapshot(container, mode)
    families = sorted({ipaddress.ip_address(address).version for address in installed["bindings"]})
    mark = 0x80000000 | secrets.randbits(16)
    redirects = []
    accepts = {}
    ingress = {}
    for family in families:
        require(f"-N {ROUTE}" not in firewall(family, "nat", "-S").splitlines(),
                "a notice firewall chain already exists")
        accepts[str(family)] = docker_accept(family, installed["private"][str(family)])
        ingress[str(family)] = prerouting(family)
        for _, rule in docker_dnat(installed, family):
            redirects.append({"family": family, "match": rule[:-4], "jump":
                rule[:-4] + ["-m", "mark", "!", "--mark", hex(mark), "-j", ROUTE]})
    require(not run("docker", "ps", "-aq", "--filter", f"name=^/{NAME}$").strip(), "a notice container already exists")

    probes = probe_addresses(installed)
    # Take trust from the running proxy and pin it for both the notice and
    # recovery. The mounted CA files are resolved from the same container.
    source, signer = ca_mount(container)
    running_ca = installed_ca(installed)
    require(running_ca == source.read_text(), "the CA mounted by the installed proxy differs from the CA it serves")
    STATE.mkdir(mode=0o700)
    state = dict(installed, version=version, families=families, mark=mark, redirects=redirects,
                 probes=probes, allow=accepts, ingress=ingress)
    save(state)
    try:
        ca = STATE / "installed-ca.pem"
        ca.write_text(running_ca)
        check_normal(installed, ca, probes)
        args = [] if installed["plain"] else ["-proxy-hosts", ",".join(installed["hosts"])]
        owner = signer.stat()
        common = ("--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                  "--entrypoint=/scro-proxy")
        leaves = json.loads(run(
            "docker", "run", "--rm", "--network=none", *common, f"--user={owner.st_uid}:{owner.st_gid}",
            "--mount", f"type=bind,src={source},dst=/data/ca.pem,readonly",
            "--mount", f"type=bind,src={signer},dst=/data/ca.key,readonly",
            image, "upgrade-notice", "issue", *args,
        ))
        credentials = STATE / "leaves"
        credentials.mkdir(mode=0o755)
        credentials.chmod(0o755)
        serve_args = ["-plain"] if installed["plain"] else []
        listener = f"tcp{families[0]}" if len(families) == 1 else "tcp"
        run("docker", "run", "-d", "--name", NAME, *common, f"--user={CONTAINER_USER}",
            "--network", installed["network"], "--mount", f"type=bind,src={credentials},dst=/leaves,readonly",
            image, "upgrade-notice", "serve", "-credentials", "/leaves", "-version", version,
            "-network", listener, *serve_args)
        notice = inspect(NAME)
        network, = notice["NetworkSettings"]["Networks"].values()
        state["notice"] = {str(family): address for family, address in container_addresses(network).items()}
        save(state)
        state["policy"] = {}
        for family in families:
            number = str(family)
            state["policy"][number] = check_forwarding(family, state["private"][number], state["notice"][number], accepts[number])
        save(state)
        # Only the reply side of an accepted TCP connection may leave this
        # namespace. IPv6 also needs its on-link neighbor discovery.
        namespace = ("nsenter", "-t", str(notice["State"]["Pid"]), "-n")
        for tool in ("iptables", "ip6tables"):
            if tool == "ip6tables" and not run(*namespace, "ip", "-6", "addr", "show").strip():
                continue
            prefix = (*namespace, tool, "-w")
            run(*prefix, "-P", "OUTPUT", "DROP")
            run(*prefix, "-A", "OUTPUT", "-p", "tcp", "--sport", str(PORT),
                "-m", "conntrack", "--ctstate", "ESTABLISHED", "--ctdir", "REPLY", "-j", "ACCEPT")
            if tool == "ip6tables":
                for icmp_type in ("neighbor-solicitation", "neighbor-advertisement"):
                    run(*prefix, "-A", "OUTPUT", "-p", "ipv6-icmp", "--icmpv6-type", icmp_type, "-j", "ACCEPT")
        configure_forwarding(state)
        for key in ("Proxy", "Agent"):
            if leaves[key]:
                temp = STATE / "leaf.tmp"
                temp.write_bytes(base64.b64decode(leaves[key], validate=True))
                os.chown(temp, 65532, 65532)
                temp.replace(credentials / f"{key.lower()}.pem")
        for family in families:
            address = state["notice"][str(family)]
            for attempt in range(20):
                try:
                    check_notice(state, address)
                    break
                except (RuntimeError, subprocess.CalledProcessError, ValueError):
                    if attempt == 19:
                        raise
                    time.sleep(0.25)
        install_route(state, installed)
        for address in probes:
            check_notice(state, address)
        state["active"] = True
        save(state)
        print(f"agent update notice: serving {version}")
    except BaseException:
        clean(state)
        raise


def finish(proxy_id):
    if not STATE.exists():
        return
    state = json.loads((STATE / "state.json").read_text())
    if state.get("restored"):
        clean(state)
        return
    require(state.get("active"), "the update notice did not finish starting")
    installed = snapshot(inspect(proxy_id), state["mode"])
    require(state["bindings"] == installed["bindings"] and state["plain"] == installed["plain"],
            "the restored proxy changed the installed agent addresses or scheme")
    require(state["network"] == installed["network"], "the restored proxy changed the installed Docker bridge")
    require(install_route(state, installed), "the restored Docker ingress selectors changed")
    ca = STATE / "installed-ca.pem"
    require(installed_ca(installed) == ca.read_text(), "the restored proxy changed the installed CA")
    check_normal(state, ca, state["probes"], mark=state["mark"])
    try:
        remove_redirects(state)
        check_normal(state, ca, state["probes"])
    except BaseException:
        install_route(state, installed)
        for address in state["probes"]:
            check_notice(state, address)
        raise
    state["restored"] = True
    save(state)
    clean(state)
    print("agent update notice: the installed route answered with the restored proxy")


def resume(proxy_id=""):
    journal = STATE / "state.json"
    if not journal.exists():
        # No container or rule is installed before the first journal write.
        shutil.rmtree(STATE)
        return
    state = json.loads(journal.read_text())
    if not state.get("active") or state.get("restored"):
        clean(state)
        return
    for family in state["families"]:
        check_notice(state, state["notice"][str(family)])
    installed = snapshot(inspect(proxy_id), state["mode"]) if proxy_id else None
    install_route(state, installed)
    for address in state["probes"]:
        check_notice(state, address)


def main():
    os.umask(0o077)
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    with STATE.with_suffix(".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        command, *args = sys.argv[1:]
        if command == "start":
            start(*args)
        elif command == "resume":
            resume(*args)
        elif command == "finish":
            finish(*args)
        else:
            raise RuntimeError("expected start, resume or finish")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"scro-host: agent update notice: {error}")
