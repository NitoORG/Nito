def vpn_forward6(root, devices):
    def get(name, key):
        with open(os.path.join(root, name, key), 'r') as stream:
            return stream.read().strip()

    def set_value(name, key, value):
        with open(os.path.join(root, name, key), 'w') as stream:
            stream.write(value + '\n')

    for name in devices:
        if not re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', name) or name in ('all', 'default', 'lo'):
            fail('The server operation could not be completed safely.', 'refused', 'IPv6')
    if get('all', 'forwarding') == '1':
        return
    if all(os.path.isfile(os.path.join(root, name, 'force_forwarding')) for name in devices):
        for name in devices:
            if get(name, 'force_forwarding') != '1':
                set_value(name, 'force_forwarding', '1')
        return
    changed = []
    try:
        for name in os.listdir(root):
            if name in ('lo', 'all', 'nito-wg0') or re.fullmatch('ns[a-f0-9]{12}', name):
                continue
            if get(name, 'forwarding') == '0' and get(name, 'accept_ra') == '1':
                set_value(name, 'accept_ra', '2')
                changed.append(name)
        set_value('all', 'forwarding', '1')
    except Exception:
        if get('all', 'forwarding') == '0':
            for name in changed:
                if os.path.isdir(os.path.join(root, name)):
                    set_value(name, 'accept_ra', '1')
        raise
