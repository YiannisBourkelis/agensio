import csv, glob, os, re, statistics, sys
# table.py DIR...: per binary and row, the median of each counter a request over the rounds.
for d in sys.argv[1:]:
    runs = {}
    for f in sorted(glob.glob(f'{d}/*-m*-r*.csv')):
        side, m, r = re.match(r'(.+)-m(\d+)-r(\d+)\.csv', os.path.basename(f)).groups()
        n = next(int(l.split()[5]) for l in open(f[:-4] + '.txt') if l.startswith('requests:'))
        vals = {}
        for row in csv.reader(l for l in open(f) if l[0].isdigit()):
            name = row[2].removesuffix(':u')
            vals[name] = float(row[0]) / n
        runs.setdefault((side, int(m)), []).append(vals)
    sides = list(dict.fromkeys(s for s, _ in runs))
    keys = ['instructions', 'cycles', 'L1-icache-load-misses', 'de_no_dispatch_per_slot.no_ops_from_frontend', 'branch-misses']
    short = {'instructions': 'instructions', 'cycles': 'cycles', 'L1-icache-load-misses': 'L1i misses', 'de_no_dispatch_per_slot.no_ops_from_frontend': 'slots the front end left empty', 'branch-misses': 'branch misses'}
    print(f'\n{d}')
    for m in (64, 10):
        present = [k for k in keys if any(k in v for v in runs.get((sides[0], m), []))]
        print(f'\n| {m} streams | ' + ' | '.join(short[k] for k in present) + ' | cycles / first |')
        print('|---' * (len(present) + 2) + '|')
        first = None
        for s in sides:
            rs = runs.get((s, m), [])
            if not rs: continue
            med = {k: statistics.median(v[k] for v in rs) for k in present}
            first = first or med['cycles']
            cells = [f"{med[k]:,.0f}" if med[k] >= 100 else f"{med[k]:.1f}" for k in present]
            per = ' / '.join(f"{v['cycles']:,.0f}" for v in rs)
            print(f'| {s} | ' + ' | '.join(cells) + f' | {med["cycles"] / first:.3f} |  rounds: {per}')
