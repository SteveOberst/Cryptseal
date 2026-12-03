"""Check documentation language order, source imports, API coverage and HTML links."""
import argparse
import ast
from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from generate_abi_values import contract
from generate_api import outputs as api_outputs

ROOT = Path(__file__).resolve().parents[1]
PROJECT_DOCUMENTS = ('README.md', 'THIRD_PARTY_NOTICES.md')
DOCS_HOST = 'steveoberst.github.io'
DOCS_BASE = '/Cryptseal/'
PRIORITY = {'C': 0, 'C / C++': 0, 'C++': 1, 'Python': 2,
            'Java': 3, 'Java / Kotlin': 3, 'Kotlin': 4}


def sources():
    docs = ROOT / 'docs'
    combined = ''
    count = 0
    for path in docs.rglob('*.md'):
        text = path.read_text(encoding='utf-8')
        combined += text
        for match in re.finditer(r'^([ \t]*)::: code-group\n(.*?)^\1:::', text, re.M | re.S):
            titles = re.findall(r'^(?:\s*```\w+|\s*<<< [^\n]+) \[([^\]]+)\]', match[2], re.M)
            ranks = [PRIORITY[title] for title in titles if title in PRIORITY]
            if ranks != sorted(ranks):
                raise ValueError(f'{path}: wrong language order: {titles}')
        for match in re.finditer(r'^\s*<<< @/([^\s#{]+)(?:#([\w-]+))?\{(\w+)}(?: \[([^\]]+)])?', text, re.M):
            source = (docs / match[1]).resolve()
            if not any(source.is_relative_to(ROOT / root) for root in ('examples/docs', 'examples/dependency')):
                raise ValueError(f'{path}: undocumented example source root: {source}')
            code = source.read_text(encoding='utf-8')
            if match[2]:
                region = re.search(r'^.*#?region ' + re.escape(match[2]) + r'\s*\n(.*?)^.*(?:#?endregion|end region) ' + re.escape(match[2]) + r'\s*$', code, re.M | re.S)
                if not region:
                    # Python uses '# region' and '# endregion'.
                    region = re.search(r'^\s*# region ' + re.escape(match[2]) + r'\s*\n(.*?)^\s*# endregion ' + re.escape(match[2]) + r'\s*$', code, re.M | re.S)
                if not region:
                    raise ValueError(f'{path}: missing region {match[2]} in {source}')
            if match[4] and match[4] != dict((lang, title) for lang, title in
                    [('c','C'),('cpp','C++'),('python','Python'),('java','Java'),('kotlin','Kotlin')])[match[3]]:
                raise ValueError(f'{path}: wrong language title on {source}')
            count += 1
        if '```mermaid' in text or re.search(r'\bcs_\w+_v1\b', text):
            raise ValueError(f'{path}: obsolete diagram or versioned API identifier')
    headers = '\n'.join((ROOT / 'include/cryptseal' / item).read_text(encoding='utf-8')
                        for item in (ROOT / 'cmake/public-headers.txt').read_text().splitlines())
    functions = set(re.findall(r'CS_API\s+[^;]*?\b(cs_\w+)\s*\(', headers))
    reference = (docs / 'reference/c.md').read_text(encoding='utf-8')
    if functions - set(re.findall(r'\bcs_\w+\b', reference)):
        raise ValueError('C reference omits public functions')
    values, _ = contract()
    rows = {name:int(value) for value,name in re.findall(
        r'^\| (\d+) \| `(\w+)`', (docs / 'errors.md').read_text(), re.M)}
    generated = api_outputs()
    module = ast.parse(generated['python/cryptseal/__init__.py'])
    model = ast.parse(generated['python/cryptseal/_model.py'])
    for node in [*module.body, *model.body]:
        if isinstance(node, ast.Assign) and any(isinstance(n, ast.Name) and n.id == '__all__' for n in node.targets):
            for name in ast.literal_eval(node.value):
                if not re.search(r'\b' + name + r'\b', combined):
                    raise ValueError(f'Undocumented Python export: {name}')
        if isinstance(node, ast.ClassDef) and node.name == 'Status':
            for member in node.body:
                if isinstance(member, ast.Assign):
                    name = member.targets[0].id
                    if rows.get(name) != values['CS_' + name]:
                        raise ValueError(f'Status table differs from C: {name}')
    for path in (ROOT / 'examples/docs/python').glob('*.py'):
        compile(path.read_text(encoding='utf-8'), str(path), 'exec')
    for path in (ROOT / 'examples/docs').rglob('*'):
        if path.suffix not in {'.c', '.cpp', '.h', '.hpp', '.py', '.java', '.kt'}:
            continue
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if len(line) > 80:
                raise ValueError(f'{path}:{number}: example exceeds 80 columns')
    print(f'Checked language order, {count} source imports, {len(functions)} ABI functions and statuses')


def markdown_links(path):
    # Match destinations independently so badge images and their enclosing
    # release/license links are both checked.
    return re.findall(r'\]\(([^\s)]+)\)', path.read_text(encoding='utf-8'))


def project_links():
    for name in PROJECT_DOCUMENTS:
        path = ROOT/name
        for target in markdown_links(path):
            url = urlsplit(target)
            if url.scheme or url.netloc or not url.path:
                continue
            destination = (path.parent / unquote(url.path)).resolve()
            if not destination.is_relative_to(ROOT) or not destination.is_file():
                raise ValueError(f'{name}: broken repository link: {target}')
    print('Checked repository links in project guides')


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids, self.links = set(), []
        text = path.read_text(encoding='utf-8')
        if re.search(r'@CRYPTSEAL_(?:VERSION|PYTHON_VERSION)@', text):
            raise ValueError(f'Unresolved version in {path}')
        self.feed(text)

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if 'id' in values:
            self.ids.add(values['id'])
        if tag in ('a', 'img', 'script', 'link'):
            link = values.get('href') or values.get('src')
            if link:
                self.links.append(link)


def links(site, base):
    site = site.resolve()
    pages = {path.resolve(): Page(path) for path in site.rglob('*.html')}
    if not pages:
        raise ValueError(f'No built pages in {site}')
    targets = [(path, page.links) for path, page in pages.items()]
    targets.extend((ROOT / name, markdown_links(ROOT / name))
                   for name in PROJECT_DOCUMENTS)
    for path, page_links in targets:
        for link in page_links:
            url = urlsplit(link)
            own_site = url.hostname == DOCS_HOST
            if (url.scheme or url.netloc) and not own_site:
                continue
            if not own_site and path not in pages:
                continue
            name = unquote(url.path)
            if own_site:
                if not name.startswith(DOCS_BASE):
                    raise ValueError(f'{path}: link outside documentation: {link}')
                name = '/' + name.removeprefix(DOCS_BASE)
            elif name.startswith('/') and base != '/':
                if not name.startswith(base):
                    raise ValueError(f'{path}: link outside site base: {link}')
                name = '/' + name.removeprefix(base)
            dest = ((site / name.lstrip('/')) if name.startswith('/') else (path.parent / name)) if name else path
            if dest.is_dir():
                dest = dest / 'index.html'
            if not dest.suffix:
                dest = dest.with_suffix('.html')
            dest = dest.resolve()
            if not dest.is_file() or not dest.is_relative_to(site):
                raise ValueError(f'{path}: broken local link: {link}')
            if url.fragment and dest in pages and unquote(url.fragment) not in pages[dest].ids:
                raise ValueError(f'{path}: broken anchor: {link}')
    print(f'Checked links, assets and anchors in {len(pages)} HTML pages'
          ' and absolute documentation links in project guides')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--site', type=Path)
    parser.add_argument('--base', default='/')
    args = parser.parse_args()
    sources()
    project_links()
    if args.site:
        links(args.site, args.base)
