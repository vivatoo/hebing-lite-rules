#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
轻量版去广告规则合并（anti-AD + 秋风/AWAvenue）
------------------------------------------------
输入：anti-AD for AdGuard、AWAvenue Ads Rule（Adblock/AdGuard 语法）
输出：adblock-lite.txt —— 面向手机端与 AdGuard iOS 内容拦截器容量（单扩展 15 万上限）
       本版约 10 万条，留出约 5 万条余量

精简原则：只删"被更大范围规则完全覆盖"的冗余项，实际过滤效果不变
  1) 跨源 + 同源精确去重
  2) 父域覆盖：||a.b.c^ 若祖先 ||b.c^ 或 ||c^ 已存在则删除
  3) 例外死规则：落在 @@||x^ 覆盖范围内的屏蔽规则删除（引擎中 @@ 恒优先）
  4) 通配规则尾部已整域屏蔽的，删除
"""
import argparse, datetime, json, os, re, sys, urllib.request

SOURCES = [
    ("anti-AD", "anti-ad.txt", [
        "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt",
        "https://anti-ad.net/adguard.txt",
    ]),
    ("AWAvenue Ads Rule", "awavenue.txt", [
        "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt",
        "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt",
    ]),
]

DOM_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$')
RULE_RE = re.compile(r'^(@@)?\|\|(.+?)\^$')


def fetch(urls, cache_path, offline=False, timeout=45):
    """按顺序尝试镜像；全部失败或离线时回退缓存。返回 (content, used_url, from_cache)"""
    if not offline:
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (rule-merger)'})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    data = r.read().decode('utf-8', errors='replace')
                if data.strip():
                    os.makedirs(os.path.dirname(cache_path) or '.', exist_ok=True)
                    with open(cache_path, 'w', encoding='utf-8', newline='\n') as f:
                        f.write(data)
                    return data, url, False
            except Exception as e:
                print(f'  ! 下载失败 {url} :: {e}', file=sys.stderr)
    if os.path.exists(cache_path):
        with open(cache_path, encoding='utf-8', errors='replace') as f:
            return f.read(), urls[0], True
    raise SystemExit(f'无网络也无缓存：{urls}')


def parse(lines):
    """分类：域名屏蔽 / 例外 / 通配与非标准"""
    blocks, exceptions, patterns = set(), set(), set()
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith('!') or s.startswith('[') or s.startswith('#'):
            continue
        is_ex = s.startswith('@@')
        body = s[2:] if is_ex else s
        m = RULE_RE.match(body)
        if m:
            d = m.group(2).strip().lower()
            if '*' in d or '/' in d or '|' in d:
                patterns.add(('@@' if is_ex else '') + '||' + d + '^')
            elif DOM_RE.match(d):
                (exceptions if is_ex else blocks).add(d)
            else:
                patterns.add(('@@' if is_ex else '') + '||' + d + '^')
        else:
            patterns.add(s)
    return blocks, exceptions, patterns


def to_regex(pattern):
    esc = re.escape(pattern).replace(r'\*', '*')
    return re.compile(r'(^|\.)' + esc.replace('*', r'[a-z0-9._-]*') + r'$')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='adblock-lite.txt')
    ap.add_argument('--cache', default='rules-src')
    ap.add_argument('--offline', action='store_true')
    args = ap.parse_args()

    base = os.path.dirname(os.path.abspath(__file__))
    cache_dir = args.cache if os.path.isabs(args.cache) else os.path.join(base, args.cache)

    per_source = {}
    all_blocks, all_exceptions, all_patterns = set(), set(), set()
    for name, fname, urls in SOURCES:
        body, used_url, cached = fetch(urls, os.path.join(cache_dir, fname), args.offline)
        b, e, p = parse(body.splitlines())
        per_source[name] = dict(url=used_url, blocks=len(b), exceptions=len(e), patterns=len(p))
        all_blocks |= b; all_exceptions |= e; all_patterns |= p
        print(f'[{name}] 域名 {len(b)}  例外 {len(e)}  通配 {len(p)}' + ('  (缓存)' if cached else ''))

    input_total = len(all_blocks) + len(all_exceptions) + len(all_patterns)
    dup_across = sum(per_source[n]['blocks'] for n in per_source) - len(all_blocks)

    covered_by_parent = set()
    for d in all_blocks:
        parts = d.split('.')
        for i in range(1, len(parts)):
            if '.'.join(parts[i:]) in all_blocks:
                covered_by_parent.add(d); break

    wild_ex_re = [to_regex(p[3:-1]) for p in all_patterns if p.startswith('@@||') and p.endswith('^')]
    dead_by_exception = set()
    for d in all_blocks - covered_by_parent:
        hit = False
        parts = d.split('.')
        for i in range(len(parts)):
            if '.'.join(parts[i:]) in all_exceptions:
                hit = True; break
        if not hit:
            for rx in wild_ex_re:
                if rx.match(d):
                    hit = True; break
        if hit:
            dead_by_exception.add(d)

    final_blocks = all_blocks - covered_by_parent - dead_by_exception

    wildcard_dropped = set()
    for p in list(all_patterns):
        if not (p.startswith('||') and p.endswith('^')):
            continue
        pat = p[2:-1]
        if '*' not in pat:
            continue
        tail = pat.rsplit('*', 1)[1].lstrip('.-')
        if not tail:
            continue
        parts = tail.split('.')
        if any('.'.join(parts[i:]) in final_blocks for i in range(len(parts))):
            all_patterns.discard(p); wildcard_dropped.add(p)

    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    stats = dict(
        generated=now.strftime('%Y-%m-%d %H:%M:%S UTC+8'),
        profile='lite',
        sources=[dict(name=n, url=per_source[n]['url']) for n, _, _ in SOURCES],
        input_rules=input_total,
        duplicate_across_lists=dup_across,
        covered_by_parent_domain=len(covered_by_parent),
        dead_under_exception=len(dead_by_exception),
        wildcard_dropped=len(wildcard_dropped),
        output_rules=len(final_blocks) + len(all_exceptions) + len(all_patterns),
        final_domains=len(final_blocks),
    )

    lines = ['[Adblock Plus]',
             '! Title: Merged Slim · anti-AD + AWAvenue (国内轻量版)',
             '! Description: 国内轻量版：anti-AD + AWAvenue Ads Rule。面向手机端与 AdGuard iOS 内容拦截器容量（单扩展上限 15 万条），本版约 10 万条，留出约 5 万条余量。',
             '! Syntax: AdBlock / AdGuard',
             f'! Generated: {now.strftime("%Y-%m-%d %H:%M:%S")} UTC+8',
             f'! Rules: {stats["output_rules"]}',
             '! Sources:']
    for n, _, _ in SOURCES:
        lines.append(f'!   - {n}: {per_source[n]["url"]}')
    lines.append(f'! Removed: 跨源重复 {dup_across} 条 · 父域覆盖 {len(covered_by_parent)} 条 · 例外死规则 {len(dead_by_exception)} 条 · 通配冗余 {len(wildcard_dropped)} 条')
    lines.append('!' + '-' * 60)

    lines += [f'||{d}^' for d in sorted(final_blocks)]
    lines.append('')
    lines.append('! ---- 例外规则（优先于屏蔽，勿删）----')
    lines += [f'@@||{d}^' for d in sorted(all_exceptions)]
    if all_patterns:
        lines.append('')
        lines.append('! ---- 通配 / 非标准规则 ----')
        lines += sorted(all_patterns)
    lines.append('')

    out_path = args.out if os.path.isabs(args.out) else os.path.join(base, args.out)
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines))
    print('\n=== 结果 ===')
    for k, v in stats.items():
        if k != 'sources':
            print(f'{k}: {v}')
    stats['output_file'] = os.path.basename(out_path)
    with open(os.path.join(base, 'lite-stats.json'), 'w', encoding='utf-8') as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print('写入:', out_path)


if __name__ == '__main__':
    main()
#（注：内容由AI生成）
