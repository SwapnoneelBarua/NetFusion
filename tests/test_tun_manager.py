from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


def tun_module():
    try:
        return importlib.import_module('tun_manager')
    except ModuleNotFoundError:
        pytest.fail('Supervised TUN integration has not been implemented')


def primary(**changes):
    values = dict(name='Primary Wi-Fi', adapter_name='Wi-Fi', interface_index=42,
                  ipv4_address='192.0.2.10', gateway='192.0.2.1',
                  ipv6_address='', ipv6_gateway='', ipv6_interface_index=0,
                  link_speed_mbps=100.0, metric=25, is_virtual=False, weight=1.0)
    values.update(changes)
    return SimpleNamespace(**values)


def check_real_config(config, tmp_path):
    executable = Path(os.environ.get('NETFUSION_SING_BOX', ROOT / 'runtime' / 'sing-box.exe'))
    if os.name != 'nt' or not executable.is_file():
        pytest.skip('Official Windows sing-box runtime is required for the config integration test')
    path = tmp_path / 'config.json'
    path.write_text(json.dumps(config, indent=2), encoding='utf-8')
    completed = subprocess.run([str(executable), 'check', '-c', str(path)],
                               capture_output=True, text=True, timeout=20)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed


def test_generated_tun_config_is_accepted_by_real_pinned_sing_box(tmp_path):
    tun = tun_module()
    config = tun.build_tun_config(primary(), ('127.0.0.1', 10800), [], [])
    inbound = config['inbounds'][0]
    assert inbound['type'] == 'tun'
    assert inbound['interface_name'] == 'NetFusion-TUN'
    assert inbound['auto_route'] is True
    assert inbound['strict_route'] is True
    assert config['route']['final'] == 'aggregate'
    aggregate = next(item for item in config['outbounds'] if item['tag'] == 'aggregate')
    assert aggregate['type'] == 'socks'
    assert aggregate['version'] == '5'
    assert aggregate['server'] == '127.0.0.1'
    assert aggregate['server_port'] == 10800
    assert 'network' not in aggregate  # Empty restriction supports TCP AND RFC1928 UDP.
    check_real_config(config, tmp_path)


def test_primary_bound_bypass_and_dns_do_not_reenter_the_aggregation_proxy(tmp_path):
    tun = tun_module()
    config = tun.build_tun_config(primary(), ('127.0.0.1', 10800),
                                  ['10.20.0.0/16'], ['browser.exe'])
    direct = next(item for item in config['outbounds'] if item['tag'] == 'primary')
    assert direct['bind_interface'] == 'Wi-Fi'  # Real Windows name, not friendly display label.
    assert direct['inet4_bind_address'] == '192.0.2.10'
    assert 'inet6_bind_address' not in direct
    aggregate = next(item for item in config['outbounds'] if item['tag'] == 'aggregate')
    assert aggregate['inet4_bind_address'] == '127.0.0.1'
    assert 'bind_interface' not in aggregate
    assert not config['route'].get('auto_detect_interface')
    assert not config['route'].get('default_interface')  # Never bind loopback SOCKS to Wi-Fi.
    rules = config['route']['rules']
    own = next(rule for rule in rules if 'NetFusion.exe' in rule.get('process_name', []))
    assert {'NetFusion.exe', 'python.exe', 'pythonw.exe', 'sing-box.exe'} <= set(own['process_name'])
    assert own['outbound'] == 'primary'
    dns_rule = next(rule for rule in rules if rule.get('action') == 'hijack-dns' and 'ip_cidr' not in rule)
    assert dns_rule['port'] == [53]
    process_rule = next(rule for rule in rules if rule.get('process_name') == ['browser.exe'])
    subnet_rule = next(rule for rule in rules if rule.get('ip_cidr') == ['10.20.0.0/16'])
    # Bypass DNS keeps its original destination (including private resolvers).
    assert rules.index(own) < rules.index(process_rule) < rules.index(subnet_rule) < rules.index(dns_rule)
    assert process_rule['outbound'] == subnet_rule['outbound'] == 'primary'
    server = config['dns']['servers'][0]
    assert server['server'] == '1.1.1.1'  # Literal DoH bootstrap; no system-DNS recursion.
    assert server['type'] == 'https' and server['detour'] == 'primary'
    assert server['tls']['server_name'] == 'cloudflare-dns.com'
    assert server['tls'].get('insecure', False) is False
    assert {'127.0.0.0/8', '::1/128'} <= set(config['inbounds'][0]['route_exclude_address'])
    check_real_config(config, tmp_path)


def test_captured_ipv6_primary_source_is_bound_and_ipv6_loopback_socks_stays_local(tmp_path):
    tun = tun_module()
    path = primary(ipv6_address='2606:4700:1234::10', ipv6_gateway='fe80::1', ipv6_interface_index=42)
    config = tun.build_tun_config(path, ('::1', 10800), ['2001:db8:55::/48'], ['browser.exe'])
    direct = next(item for item in config['outbounds'] if item['tag'] == 'primary')
    assert direct['inet6_bind_address'] == '2606:4700:1234::10'
    aggregate = next(item for item in config['outbounds'] if item['tag'] == 'aggregate')
    assert aggregate['inet6_bind_address'] == '::1'
    assert 'inet4_bind_address' not in aggregate
    check_real_config(config, tmp_path)


@pytest.mark.parametrize('changes', [
    {'is_virtual': True}, {'adapter_name': 'NetFusion-TUN'}, {'interface_index': 0},
    {'ipv4_address': '0.0.0.0'}, {'ipv4_address': '127.0.0.1'},
    {'ipv4_address': 'not-an-address'}, {'gateway': ''},
])
def test_invalid_primary_is_rejected_before_config_construction(changes):
    tun = tun_module()
    with pytest.raises(ValueError, match='primary|Primary'):
        tun.build_tun_config(primary(**changes))


def test_runtime_status_checks_trusted_binary_pins_without_executing_assets(tmp_path, monkeypatch):
    tun = tun_module()
    assert tun.runtime_status(ROOT / 'runtime')[0] is True
    missing, reason = tun.runtime_status(tmp_path / 'missing')
    assert missing is False and 'runtime' in reason.lower()
    fake = tmp_path / 'tampered'
    fake.mkdir()
    (fake / 'sing-box.exe').write_bytes(b'untrusted executable')
    (fake / 'wintun.dll').write_bytes(b'untrusted dll')
    (fake / 'manifest.json').write_text(json.dumps({'schema_version': 1, 'platform': 'windows/amd64',
                                                 'sing_box_version': '1.12.12', 'wintun_version': '0.14.1'}))
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('runtime_status must not execute assets'))
    status, reason = tun.runtime_status(fake)
    assert status is False and ('hash' in reason.lower() or 'sha-256' in reason.lower())


def test_non_admin_start_fails_without_staging_or_spawning(tmp_path, monkeypatch):
    tun = tun_module()
    monkeypatch.setattr(tun, 'is_admin', lambda: False)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path))
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('No process before admin preflight'))
    manager = tun.TunManager(primary(), runtime_dir=ROOT / 'runtime')
    assert manager.running is False
    assert manager.start() is False
    assert manager.running is False
    assert 'administrator' in manager.diagnostics.lower()
    assert list(tmp_path.iterdir()) == []
    manager.stop()
    manager.stop()


def test_missing_runtime_start_fails_before_system_discovery_or_staging(tmp_path, monkeypatch):
    tun = tun_module()
    monkeypatch.setattr(tun, 'is_admin', lambda: True)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path))
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('No discovery process before runtime validation'))
    manager = tun.TunManager(primary(), runtime_dir=tmp_path / 'missing')
    assert manager.start() is False
    assert 'runtime' in manager.diagnostics.lower()
    assert list(tmp_path.iterdir()) == []


def network_state():
    return {'adapters': [{'name': 'Wi-Fi', 'index': 42, 'status': 'Up'}],
            'addresses': [{'name': 'Wi-Fi', 'index': 42, 'address': '192.0.2.10', 'prefix_length': 24}],
            'routes': [{'destination': '0.0.0.0/0', 'index': 42},
                       {'destination': '192.0.2.0/24', 'index': 42},
                       {'destination': '::/0', 'index': 42}]}


@pytest.mark.parametrize('collision, expected', [
    ('adapter', 'reserved'), ('route', 'overlap'), ('address', 'overlap'), ('primary', 'primary'),
])
def test_read_only_preflight_refuses_existing_tun_or_overlapping_networks(collision, expected, tmp_path, monkeypatch):
    tun = tun_module()
    state = network_state()
    if collision == 'adapter':
        state['adapters'].append({'name': 'NetFusion-TUN', 'index': 99, 'status': 'Down'})
    elif collision == 'route':
        state['routes'].append({'destination': '172.30.251.0/24', 'index': 99})
    elif collision == 'address':
        state['addresses'].append({'name': 'Some VPN', 'index': 99, 'address': 'fd7e:6e66:7573::2', 'prefix_length': 126})
    else:
        state['addresses'][0]['address'] = '192.0.2.11'
    monkeypatch.setattr(tun, 'is_admin', lambda: True)
    monkeypatch.setattr(tun, '_read_network_state', lambda: state)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path))
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('Must not spawn after failed preflight'))
    manager = tun.TunManager(primary(), runtime_dir=ROOT / 'runtime')
    assert manager.start() is False
    assert expected in manager.diagnostics.lower()
    assert not manager.running
    assert list(tmp_path.iterdir()) == []


def active_network_state(prefixes):
    state = network_state()
    state['adapters'].append({'name': 'NetFusion-TUN', 'index': 99, 'status': 'Up'})
    state['addresses'] += [
        {'name': 'NetFusion-TUN', 'index': 99, 'address': '172.30.251.1', 'prefix_length': 30},
        {'name': 'NetFusion-TUN', 'index': 99, 'address': 'fd7e:6e66:7573::1', 'prefix_length': 126},
    ]
    state['routes'] += [{'destination': prefix, 'index': 99} for prefix in prefixes]
    return state


@pytest.mark.parametrize('prefixes', [
    ['128.0.0.0/2', '8000::/2'],
    ['128.0.0.0/1', '8000::/1'],
    ['0.0.0.0/1', '128.0.0.0/1', '8000::/1'],
    ['128.0.0.0/1', '::/1', '8000::/1'],
    ['0.0.0.0/2', '128.0.0.0/1', '::/1', '8000::/1'],
])
def test_active_readback_rejects_incomplete_capture_route_union(prefixes):
    tun = tun_module()
    with pytest.raises(RuntimeError, match='capture routes'):
        tun._verify_active_state(active_network_state(prefixes))


@pytest.mark.parametrize('prefixes', [
    ['0.0.0.0/0', '::/0'],
    ['0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1'],
])
def test_active_readback_accepts_complete_capture_route_union(prefixes):
    assert tun_module()._verify_active_state(active_network_state(prefixes)) == 99


def capture_prefixes_except(*exclusions):
    import ipaddress
    prefixes = []
    for default in ('0.0.0.0/0', '::/0'):
        required = [ipaddress.ip_network(default)]
        for text in exclusions:
            exclusion = ipaddress.ip_network(text)
            required = [part for network in required
                        for part in (network.address_exclude(exclusion)
                                     if network.version == exclusion.version and exclusion.subnet_of(network)
                                     else [network])]
        prefixes.extend(str(network) for network in required)
    return prefixes


def test_active_readback_accepts_fragmented_ranges_excluding_only_configured_loopback():
    tun = tun_module()
    prefixes = capture_prefixes_except(*tun.TUN_ROUTE_EXCLUSIONS)
    # Exercise overlap/duplicates and arbitrary order, not an exact /1 template.
    prefixes += ['192.0.2.0/24', '192.0.2.0/24']
    assert tun._verify_active_state(active_network_state(list(reversed(prefixes)))) == 99


@pytest.mark.parametrize('gap', ['10.0.0.1/32', '172.30.251.1/32', '::/128', '2001:db8::1/128'])
def test_active_readback_rejects_even_a_single_unexcluded_address_gap(gap):
    tun = tun_module()
    prefixes = capture_prefixes_except(*tun.TUN_ROUTE_EXCLUSIONS, gap)
    with pytest.raises(RuntimeError, match='capture routes'):
        tun._verify_active_state(active_network_state(prefixes))


def test_active_readback_does_not_credit_complete_routes_on_another_adapter():
    tun = tun_module()
    state = active_network_state(['128.0.0.0/1', '8000::/1'])
    state['routes'] += [{'destination': '0.0.0.0/1', 'index': 42}, {'destination': '::/1', 'index': 42}]
    with pytest.raises(RuntimeError, match='capture routes'):
        tun._verify_active_state(state)


def test_live_network_inventory_is_read_only_without_a_tun_adapter():
    tun = tun_module()
    state = tun._read_network_state()
    assert {'adapters', 'addresses', 'routes'} <= state.keys()
    assert not any(item['name'].casefold() == 'netfusion-tun' for item in state['adapters'])
    assert tun.is_admin() is False  # This qualification is intentionally NOT elevated.


@pytest.mark.skipif(os.name != 'nt', reason='Windows Job Object integration')
def test_windows_job_kill_on_close_owns_and_reaps_a_real_benign_child(tmp_path):
    import queue
    import threading

    tun = tun_module()
    job = tun._WindowsJob()
    process = None
    try:
        process = tun._spawn_managed([sys.executable, '-u', '-c',
                                      'import time; print("benign-child-ready", flush=True); time.sleep(60)'],
                                     job, tmp_path)
        messages = queue.Queue()
        threading.Thread(target=lambda: messages.put(process.stdout.readline()), daemon=True).start()
        assert b'benign-child-ready' in messages.get(timeout=5)
        assert job.owns(process)
        assert process.poll() is None
        job.close()
        # Windows kill-on-close may report exit code 0; bounded reaping is the assertion.
        assert process.wait(timeout=5) is not None
    finally:
        job.close()
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        if process is not None:
            process.stdout.close()


@pytest.fixture
def socks_endpoint():
    import socketserver
    import threading

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            if self.request.recv(3) == b'\x05\x01\x00':
                self.request.sendall(b'\x05\x00')

    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def benign_session(tun, monkeypatch, tmp_path, *, mode='ready'):
    """Only run is replaced; real sing-box check and Windows ownership execute."""
    original = tun._spawn_managed
    processes, configs, run_processes = [], [], []
    witness = tmp_path / 'graceful-stop.txt'
    code = '''import os, signal, sys, time
from pathlib import Path
def stop(signum, frame):
    Path(os.environ['NETFUSION_BENIGN_STOP_WITNESS']).write_text('graceful')
    print('benign child stopped gracefully', flush=True)
    sys.exit(0)
signal.signal(signal.SIGBREAK, stop)
print('INFO sing-box started (0.01s)', flush=True)
# Python dispatches SIGBREAK between bytecode steps; a long Sleep is not interrupted.
while True:
    time.sleep(0.05)
'''
    if mode == 'fail':
        code = 'import sys; print("FATAL simulated start failure", flush=True); sys.exit(2)'
    elif mode == 'no-ready':
        code = 'import time; print("still initializing", flush=True); time.sleep(60)'
    elif mode == 'exit-later':
        code = 'import time; print("INFO sing-box started (0.01s)",flush=True); time.sleep(0.5); raise SystemExit(3)'

    def launch(command, job, cwd, **kwargs):
        is_run = Path(command[0]).name.lower() == 'sing-box.exe' and 'run' in command[1:]
        if is_run:
            config_path = Path(command[command.index('-c') + 1])
            configs.append((config_path, json.loads(config_path.read_text('utf-8'))))
            command = [sys.executable, '-u', '-c', code]
            kwargs['env'] = {**(kwargs.get('env') or os.environ), 'NETFUSION_BENIGN_STOP_WITNESS': str(witness)}
        child = original(command, job, cwd, **kwargs)
        processes.append(child)
        if is_run:
            run_processes.append(child)
        return child

    def inventory():
        state = network_state()
        if any(child.poll() is None for child in run_processes):
            state['adapters'].append({'name': 'NetFusion-TUN', 'index': 99, 'status': 'Up'})
            state['addresses'] += [
                {'name': 'NetFusion-TUN', 'index': 99, 'address': '172.30.251.1', 'prefix_length': 30},
                {'name': 'NetFusion-TUN', 'index': 99, 'address': 'fd7e:6e66:7573::1', 'prefix_length': 126},
            ]
            state['routes'] += [{'destination': '0.0.0.0/1', 'index': 99},
                                {'destination': '128.0.0.0/1', 'index': 99},
                                {'destination': '::/1', 'index': 99},
                                {'destination': '8000::/1', 'index': 99}]
        return state

    monkeypatch.setattr(tun, 'is_admin', lambda: True)
    monkeypatch.setattr(tun, '_read_network_state', inventory)
    monkeypatch.setattr(tun, '_spawn_managed', launch)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path))
    return processes, configs, run_processes, witness


@pytest.mark.skipif(os.name != 'nt', reason='Windows child lifecycle integration; NOT live TUN')
def test_checked_config_starts_owned_child_and_stop_cleans_private_configuration(socks_endpoint, tmp_path, monkeypatch):
    tun = tun_module()
    processes, configs, run_processes, witness = benign_session(tun, monkeypatch, tmp_path)
    path = primary()
    manager = tun.TunManager(path, socks_endpoint, runtime_dir=ROOT / 'runtime')
    path.ipv4_address = '192.0.2.111'  # Constructor must have captured the original primary.
    try:
        assert manager.start() is True, manager.diagnostics
        assert manager.running is True
        assert len(configs) == 1
        config_path, config = configs[0]
        assert config_path.is_file()
        assert config_path.is_relative_to(tmp_path)
        direct = next(item for item in config['outbounds'] if item['tag'] == 'primary')
        assert direct['inet4_bind_address'] == '192.0.2.10'
        assert manager._job.owns(run_processes[0])
        assert manager.start() is True  # Idempotent: do not create a second TUN child.
        assert len(run_processes) == 1
        manager.stop()
        assert manager.running is False
        assert all(child.poll() is not None for child in processes)
        assert not config_path.exists()
        assert witness.read_text() == 'graceful'
        assert 'stopped' in manager.diagnostics.lower()
        manager.stop()
    finally:
        manager.stop()
        for child in processes:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


@pytest.mark.parametrize('socks, subnets, processes', [
    (('0.0.0.0', 10800), [], []), (('192.0.2.1', 10800), [], []),
    (('localhost', 10800), [], []), (('127.0.0.1', 0), [], []),
    (('127.0.0.1', True), [], []), (('127.0.0.1', '10800'), [], []),
    (('127.0.0.1', 10800), ['192.0.2.3/24'], []),
    (('127.0.0.1', 10800), ['not-a-subnet'], []),
    (('127.0.0.1', 10800), [], ['*.exe']),
    (('127.0.0.1', 10800), [], [r'C:\\Apps\\browser.exe']),
])
def test_invalid_socks_endpoint_or_bypass_policy_is_rejected_before_staging(socks, subnets, processes):
    tun = tun_module()
    with pytest.raises(ValueError):
        tun.build_tun_config(primary(), socks, subnets, processes)


def selected_route_action(rules, *, process, destination, port):
    """Evaluate just the emitted match criteria; this is NOT live TUN evidence."""
    import ipaddress
    address = ipaddress.ip_address(destination)

    def matches(rule):
        if rule.get('type') == 'logical':
            results = [matches(child) for child in rule['rules']]
            match = all(results) if rule['mode'] == 'and' else any(results)
        else:
            match = True
            if 'ip_version' in rule:
                match &= address.version == rule['ip_version']
            if 'process_name' in rule:
                match &= process in rule['process_name']
            if 'ip_cidr' in rule:
                match &= any(address in ipaddress.ip_network(prefix) for prefix in rule['ip_cidr'])
            if 'port' in rule:
                match &= port in rule['port']
        return not match if rule.get('invert') else match

    return next((rule['action'] for rule in rules if matches(rule)), 'aggregate')


@pytest.mark.parametrize('missing_family', [4, 6])
@pytest.mark.parametrize('port', [53, 443])
@pytest.mark.parametrize('bypass_kind', ['self', 'process', 'subnet'])
def test_unavailable_primary_family_rejects_all_direct_bypass_even_dns(missing_family, port, bypass_kind, tmp_path):
    tun = tun_module()
    path = primary()
    if missing_family == 4:
        path = primary(ipv4_address='', gateway='', ipv6_address='2606:4700:1234::10',
                       ipv6_gateway='fe80::1', ipv6_interface_index=42)
    subnet = '198.51.100.0/24' if missing_family == 4 else '2001:db8:55::/48'
    destination = '198.51.100.53' if missing_family == 4 else '2001:db8:55::53'
    if bypass_kind != 'subnet':
        # Isolate the process/self criterion from the matching subnet.
        destination = '203.0.113.53' if missing_family == 4 else '2001:db8:66::53'
    process = {'self': 'sing-box.exe', 'process': 'browser.exe', 'subnet': 'ordinary.exe'}[bypass_kind]
    config = tun.build_tun_config(path, bypass_subnets=[subnet], bypass_processes=['browser.exe'])
    assert selected_route_action(config['route']['rules'], process=process, destination=destination,
                                 port=port) == 'reject', 'Missing source binding must not fall through to OS egress'
    ordinary_destination = '203.0.113.53' if missing_family == 4 else '2001:db8:66::53'
    assert selected_route_action(config['route']['rules'], process='ordinary.exe',
                                 destination=ordinary_destination, port=53) == 'hijack-dns'
    check_real_config(config, tmp_path)


def test_ipv6_direct_bypass_is_fail_closed_without_a_captured_ipv6_source(tmp_path):
    tun = tun_module()
    config = tun.build_tun_config(primary(), ('127.0.0.1', 10800), ['2001:db8:55::/48'], ['browser.exe'])
    guard = next(rule for rule in config['route']['rules'] if rule.get('action') == 'reject')
    assert guard['action'] == 'reject'
    assert guard['type'] == 'logical' and guard['mode'] == 'and'
    assert {'ip_version': 6} in guard['rules']
    assert 'primary' not in json.dumps(guard)
    assert 'browser.exe' in json.dumps(guard)
    check_real_config(config, tmp_path)

@pytest.mark.parametrize('destination', ['172.30.251.2', 'fd7e:6e66:7573::2'])
@pytest.mark.parametrize('process', ['ordinary.exe', 'browser.exe'])
def test_default_bypass_does_not_swallow_owned_tun_dns(destination, process, tmp_path):
    tun = tun_module()
    config = tun.build_tun_config(primary(), bypass_processes=['browser.exe'])
    assert selected_route_action(config['route']['rules'], process=process, destination=destination, port=53) == 'hijack-dns', 'Default private bypass swallowed the synthetic TUN DNS endpoint'
    assert selected_route_action(config['route']['rules'], process='browser.exe', destination='192.168.1.53', port=53) == 'route'
    dns_rules = config['dns'].get('rules', [])
    assert any('browser.exe' in rule.get('process_name', []) and rule.get('server') == 'dns-primary' for rule in dns_rules), 'Bypass-process synthetic DNS must select the primary resolver'
    check_real_config(config, tmp_path)



@pytest.mark.skipif(os.name != 'nt', reason='Windows named ownership lease; NOT live TUN')
def test_named_lease_prevents_a_second_session_even_with_a_stale_inventory(socks_endpoint, tmp_path, monkeypatch):
    tun = tun_module()
    processes, configs, run_children, _ = benign_session(tun, monkeypatch, tmp_path)
    first = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    second = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    try:
        assert first.start(), first.diagnostics
        monkeypatch.setattr(tun, '_read_network_state', network_state)
        assert second.start() is False
        assert len(run_children) == 1
        assert 'another' in second.diagnostics.lower() or 'owner' in second.diagnostics.lower()
        assert first.running is True
    finally:
        second.stop()
        first.stop()
        for child in processes:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


@pytest.mark.skipif(os.name != 'nt', reason='Windows lifecycle cleanup; NOT live TUN')
def test_private_config_deletion_failure_is_reported_and_can_be_retried(socks_endpoint, tmp_path, monkeypatch):
    tun = tun_module()
    processes, configs, _, _ = benign_session(tun, monkeypatch, tmp_path)
    manager = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    original = tun.shutil.rmtree
    attempts = []
    try:
        assert manager.start(), manager.diagnostics
        config_path = configs[0][0]
        def fail_once(path, *args, **kwargs):
            if Path(path) == config_path.parent and not attempts:
                attempts.append(path)
                raise PermissionError('simulated file lock')
            return original(path, *args, **kwargs)
        monkeypatch.setattr(tun.shutil, 'rmtree', fail_once)
        assert manager.stop() is False
        assert manager.running is False
        assert all(child.poll() is not None for child in processes)
        assert 'configuration cleanup failed' in manager.diagnostics.lower()
        assert config_path.exists()
        assert manager.stop() is True
        assert not config_path.exists()
    finally:
        manager.stop()
        for child in processes:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


@pytest.mark.skipif(os.name != 'nt', reason='Windows startup rollback; NOT live TUN')
@pytest.mark.parametrize('mode, expected', [('fail', 'simulated start failure'), ('no-ready', 'timed out')])
def test_start_failure_or_readiness_timeout_reaps_all_children_and_config(mode, expected, socks_endpoint, tmp_path, monkeypatch):
    tun = tun_module()
    processes, configs, _, _ = benign_session(tun, monkeypatch, tmp_path, mode=mode)
    manager = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    manager.START_TIMEOUT = 0.2
    manager.STOP_TIMEOUT = 0.2
    try:
        assert manager.start() is False
        assert not manager.running
        assert expected in manager.diagnostics.lower()
        assert all(child.poll() is not None for child in processes)
        assert manager._job is None and manager._lease is None
        assert configs and not configs[0][0].exists()
    finally:
        manager.stop()


@pytest.mark.skipif(os.name != 'nt', reason='Windows crash supervision; NOT live TUN')
def test_unexpected_child_exit_releases_ownership_and_removes_config(socks_endpoint, tmp_path, monkeypatch):
    import time
    tun = tun_module()
    processes, configs, _, _ = benign_session(tun, monkeypatch, tmp_path, mode='exit-later')
    manager = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    try:
        assert manager.start(), manager.diagnostics
        deadline = time.monotonic() + 5
        while configs[0][0].exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not manager.running
        assert 'unexpectedly' in manager.diagnostics.lower()
        assert all(child.poll() is not None for child in processes)
        assert not configs[0][0].exists()
        assert manager._job is None and manager._lease is None
    finally:
        manager.stop()


def test_unavailable_local_socks_fails_before_a_config_or_child_exists(tmp_path, monkeypatch):
    import socket
    tun = tun_module()
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        address = reserved.getsockname()
    monkeypatch.setattr(tun, 'is_admin', lambda: True)
    monkeypatch.setattr(tun, '_read_network_state', network_state)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path))
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('SOCKS preflight must precede all children'))
    manager = tun.TunManager(primary(), address, runtime_dir=ROOT / 'runtime')
    assert not manager.start()
    assert 'socks5' in manager.diagnostics.lower()
    assert list(tmp_path.iterdir()) == []
    assert manager._lease is None


@pytest.mark.skipif(os.name != 'nt', reason='Real sing-box rejection; NOT live TUN')
def test_real_config_check_rejection_prevents_run_and_cleans_staging(socks_endpoint, tmp_path, monkeypatch):
    tun = tun_module()
    processes, _, run_children, _ = benign_session(tun, monkeypatch, tmp_path)
    original = tun.build_tun_config
    def bad_config(*args, **kwargs):
        value = original(*args, **kwargs)
        value['intentionally_unknown_config_field'] = True
        return value
    monkeypatch.setattr(tun, 'build_tun_config', bad_config)
    manager = tun.TunManager(primary(), socks_endpoint, runtime_dir=ROOT / 'runtime')
    assert manager.start() is False
    assert 'check rejected' in manager.diagnostics.lower()
    assert 'unknown field' in manager.diagnostics.lower()
    assert not run_children
    assert all(child.poll() is not None for child in processes)
    assert not list(tmp_path.rglob('config.json'))
    assert manager._job is None and manager._lease is None


@pytest.mark.skipif(os.name != 'nt', reason='Native suspended child ownership failure')
def test_failed_job_assignment_terminates_child_before_it_executes(tmp_path, monkeypatch):
    tun = tun_module()
    job = tun._WindowsJob()
    spawned = []
    original = subprocess.Popen
    def record(*args, **kwargs):
        process = original(*args, **kwargs)
        spawned.append(process)
        return process
    monkeypatch.setattr(subprocess, 'Popen', record)
    def reject_assignment(process):
        raise OSError('simulated Job ownership failure')
    monkeypatch.setattr(job, 'assign', reject_assignment)
    witness = tmp_path / 'must-not-execute.txt'
    try:
        with pytest.raises(OSError, match='Job ownership failure'):
            tun._spawn_managed([sys.executable, '-c', 'from pathlib import Path; Path(' + repr(str(witness)) + ').write_text("executed")'], job, tmp_path)
        assert spawned and spawned[0].poll() is not None
        assert not witness.exists()
    finally:
        job.close()


@pytest.mark.skipif(os.name != 'nt', reason='Actual sing-box non-TUN lifecycle integration')
def test_actual_sing_box_can_be_signalled_gracefully_without_any_tun_inbound(tmp_path):
    import threading
    tun = tun_module()
    session = tmp_path / 'non-tun-session'
    session.mkdir(mode=0o700)
    path = session / 'no-tun.json'
    path.write_text(json.dumps({'log': {'level': 'info'}, 'outbounds': [{'type': 'direct', 'tag': 'noop'}]}))
    manager = tun.TunManager(primary(), runtime_dir=ROOT / 'runtime')
    manager._job = tun._WindowsJob()
    manager._config_dir = session
    ready = threading.Event()
    try:
        child = tun._spawn_managed([ROOT / 'runtime' / 'sing-box.exe', 'run', '-c', path], manager._job, ROOT / 'runtime', graceful=True)
        manager._process = child
        manager._reader = threading.Thread(target=manager._read_output, args=(child, ready), daemon=True)
        manager._reader.start()
        assert ready.wait(timeout=5), manager.diagnostics
        assert manager._job.owns(child)
        assert manager._interrupt(child)
        assert child.wait(timeout=5) == 0
        assert manager.stop()
        assert not session.exists()
    finally:
        manager.stop()


@pytest.mark.parametrize('ipv4_present', [False, True])
@pytest.mark.parametrize('source, gateway', [
    ('fe80::1234', 'fe80::1'), ('fd00::10', 'fe80::1'),
    ('::ffff:192.0.2.10', 'fe80::1'), ('2001:db8::10', 'fe80::1'),
    ('2606:4700:1234::10', ''), ('2606:4700:1234::10', '::'),
    ('2606:4700:1234::10', '::1'), ('2606:4700:1234::10', 'ff02::1'),
    ('2606:4700:1234::10', '::ffff:192.0.2.1'),
    ('2606:4700:1234::10', 'not-an-address'), ('2606:4700:1234::10', 'fe80::1%42'),
])
def test_primary_ipv6_requires_global_source_and_usable_gateway_even_with_ipv4(source, gateway, ipv4_present):
    values = dict(ipv6_address=source, ipv6_gateway=gateway, ipv6_interface_index=42)
    if not ipv4_present:
        values.update(ipv4_address='', gateway='')
    with pytest.raises(ValueError, match='primary|Primary'):
        tun_module().build_tun_config(primary(**values))


@pytest.mark.parametrize('changes', [
    {'interface_index': True}, {'adapter_name': 'Wi-Fi\nAnother'},
    {'ipv6_address': '2001:db8::10%42', 'ipv6_gateway': 'fe80::1', 'ipv6_interface_index': 42},
    {'ipv6_address': '2001:db8::10', 'ipv6_gateway': 'fe80::1', 'ipv6_interface_index': 0},
])
def test_primary_binding_rejects_ambiguous_or_uncaptured_interface_metadata(changes):
    tun = tun_module()
    with pytest.raises(ValueError, match='primary|Primary'):
        tun.build_tun_config(primary(**changes))


def test_failed_network_cleanup_keeps_ownership_until_readback_succeeds(monkeypatch):
    from unittest.mock import Mock
    tun = tun_module()
    manager = tun.TunManager(primary(), runtime_dir=ROOT / 'runtime')
    lease = Mock()
    manager._lease = lease
    manager._had_run = True
    manager._active_index = 99
    state = network_state()
    state['adapters'].append({'name': 'NetFusion-TUN', 'index': 99, 'status': 'Down'})
    monkeypatch.setattr(tun, '_read_network_state', lambda: state)
    assert manager.stop() is False
    assert manager._lease is lease, 'Failed TUN cleanup discarded ownership before verified removal'
    assert manager.stop() is False, 'A retry must not invent successful network cleanup'
    lease.close.assert_not_called()
    monkeypatch.setattr(tun, '_read_network_state', network_state)
    assert manager.stop() is True
    assert manager._lease is None
    lease.close.assert_called_once()


def test_ipv6_only_primary_builds_a_real_checked_tun_configuration(tmp_path):
    tun = tun_module()
    path = primary(ipv4_address='', gateway='', ipv6_address='2606:4700:1234::10',
                   ipv6_gateway='fe80::1', ipv6_interface_index=42)
    try:
        config = tun.build_tun_config(path)
    except ValueError as error:
        pytest.fail(f'IPv6-only TUN primary support is missing: {error}')
    direct = next(item for item in config['outbounds'] if item['tag'] == 'primary')
    assert direct['inet6_bind_address'] == '2606:4700:1234::10'
    assert 'inet4_bind_address' not in direct
    server = config['dns']['servers'][0]
    assert server['server'] == '2606:4700:4700::1111'
    assert direct['domain_resolver']['strategy'] == 'ipv6_only'
    assert config['dns']['strategy'] == 'prefer_ipv4'
    check_real_config(config, tmp_path)


def test_normal_tun_dns_uses_healthy_aggregation_while_bypass_dns_stays_primary(tmp_path):
    tun = tun_module()
    config = tun.build_tun_config(primary())
    servers = {server['tag']: server for server in config['dns']['servers']}
    final = config['dns']['final']
    assert servers[final]['detour'] == 'aggregate', 'Ordinary DNS is pinned to a primary that may leave the healthy pool'
    direct = next(item for item in config['outbounds'] if item['tag'] == 'primary')
    resolver = direct['domain_resolver']['server']
    assert servers[resolver]['detour'] == 'primary'
    assert servers[final]['tls'].get('insecure', False) is False
    assert config['route']['default_domain_resolver'] == final
    check_real_config(config, tmp_path)


def test_self_bypass_includes_the_actual_portable_executable_name(monkeypatch, tmp_path):
    tun = tun_module()
    monkeypatch.setattr(tun.sys, 'executable', r'C:\Tools\NetFusion-1.1.0-x64.exe')
    config = tun.build_tun_config(primary())
    own = next(rule for rule in config['route']['rules'] if 'NetFusion.exe' in rule.get('process_name', []))
    assert 'NetFusion-1.1.0-x64.exe' in own['process_name'], 'Portable self-process can reenter TUN instead of the physical-bound bypass'
    check_real_config(config, tmp_path)


@pytest.mark.parametrize('ipv6_only', [False, True])
def test_aggregation_doh_bootstrap_keeps_both_families_without_system_dns(ipv6_only, tmp_path):
    tun = tun_module()
    path = primary()
    if ipv6_only:
        path = primary(ipv4_address='', gateway='', ipv6_address='2606:4700:1234::10',
                       ipv6_gateway='fe80::1', ipv6_interface_index=42)
    config = tun.build_tun_config(path)
    servers = {item['tag']: item for item in config['dns']['servers']}
    doh = servers['dns-aggregate']
    assert doh['server'] == 'cloudflare-dns.com', 'A startup-family literal prevents cross-family failover'
    bootstrap = servers[doh['domain_resolver']['server']]
    assert bootstrap['type'] == 'hosts'
    assert bootstrap['predefined'][doh['server']] == ['1.1.1.1', '2606:4700:4700::1111']
    assert doh['domain_resolver']['strategy'] == 'prefer_ipv4'
    assert config['dns']['strategy'] == 'prefer_ipv4'  # Answers may use either healthy pool family.
    assert doh['detour'] == 'aggregate'
    assert doh['tls'] == {'enabled': True, 'server_name': 'cloudflare-dns.com'}
    assert all(server['type'] != 'local' for server in servers.values())
    check_real_config(config, tmp_path)


@pytest.mark.skipif(os.name != 'nt', reason='Real pinned sing-box loopback DNS integration; NOT live TUN')
@pytest.mark.parametrize('ipv6_only', [False, True])
def test_real_sing_box_doh_reconnects_across_pool_families_without_system_dns(ipv6_only, tmp_path):
    import ipaddress
    import socket
    import struct
    import threading
    from tun_dns_probe import dns_query, socks_doh_pool

    tun = tun_module()
    assert tun.runtime_status(ROOT / 'runtime')[0]
    assert not tun.is_admin(), 'This test must never be elevated'
    path = primary()
    if ipv6_only:
        path = primary(ipv4_address='', gateway='', ipv6_address='2606:4700:1234::10',
                       ipv6_gateway='fe80::1', ipv6_interface_index=42)
    with socks_doh_pool(tmp_path) as (endpoint, certificate, pool):
        config = tun.build_tun_config(path, endpoint, [], [])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
            reservation.bind(('127.0.0.1', 0))
            dns_port = reservation.getsockname()[1]
        # Only replace capture with loopback UDP, not the generated DNS/dialer
        # pipeline. No TUN adapter, OS routes, UAC or outside DNS is involved.
        config['inbounds'] = [{'type': 'direct', 'tag': 'loopback-dns', 'listen': '127.0.0.1',
                               'listen_port': dns_port, 'network': 'udp',
                               'override_address': '1.1.1.1', 'override_port': 53}]
        config['route']['rules'] = [{'port': [53], 'action': 'hijack-dns'}]
        config['dns']['disable_cache'] = True
        servers = {item['tag']: item for item in config['dns']['servers']}
        doh = servers['dns-aggregate']
        doh['tls']['certificate_path'] = str(certificate)
        # A reserved .invalid bootstrap proves predefined lookup is used:
        # an accidental system-DNS fallback cannot resolve this name.
        bootstrap = servers[doh['domain_resolver']['server']]
        bootstrap['predefined']['netfusion-doh-bootstrap.invalid'] = bootstrap['predefined'].pop(doh['server'])
        doh['server'] = 'netfusion-doh-bootstrap.invalid'
        config_path = tmp_path / 'non-tun-dns.json'
        config_path.write_text(json.dumps(config), encoding='utf-8')
        check_real_config(config, tmp_path)
        manager = tun.TunManager(path, endpoint, runtime_dir=ROOT / 'runtime')
        manager._job = tun._WindowsJob()
        ready = threading.Event()
        try:
            child = tun._spawn_managed([ROOT / 'runtime' / 'sing-box.exe', 'run', '-c', config_path],
                                       manager._job, ROOT / 'runtime')
            manager._process = child
            manager._reader = threading.Thread(target=manager._read_output, args=(child, ready), daemon=True)
            manager._reader.start()
            assert ready.wait(timeout=5), manager.diagnostics
            for number, (family, qtype) in enumerate([(6, 1), (4, 28), (6, 28), (4, 1)]):
                pool['family'] = family
                before = len(pool['requests'])
                query = dns_query(f'pool-{number}.invalid', qtype, 100 + number)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(5)
                    client.sendto(query, ('127.0.0.1', dns_port))
                    response, _ = client.recvfrom(4096)
                assert struct.unpack('!6H', response[:12]) == (100 + number, 0x8180, 1, 1, 0, 0)
                answer = ipaddress.ip_address('203.0.113.77' if qtype == 1 else '2001:db8::77').packed
                assert response.endswith(answer)
                expected = (1, '1.1.1.1', 443) if family == 4 else (4, '2606:4700:4700::1111', 443)
                attempts = pool['requests'][before:]
                assert attempts[-1] == expected
                if family == 6:
                    assert set(attempts) == {(1, '1.1.1.1', 443), (4, '2606:4700:4700::1111', 443)}
                else:
                    assert set(attempts) == {(1, '1.1.1.1', 443)}
                print(f'primary_ipv6_only={ipv6_only} pool_family={family} qtype={qtype} SOCKS={attempts} DNS_reply=validated')
            assert not pool['errors'], '\n'.join(pool['errors'])
            assert len(pool['sni']) >= 4 and set(pool['sni']) == {'cloudflare-dns.com'}
            assert len(pool['successes']) == 4
        finally:
            manager.stop()  # No _had_run: no simulated TUN/network cleanup.
        assert child.poll() is not None
