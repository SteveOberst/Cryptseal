"""Check published documentation URLs against the built site before deployment."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import check_docs


class DocumentationLinkTests(unittest.TestCase):
    def test_badges_include_the_image_and_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'README.md'
            path.write_text('[![License](https://img.example/badge)](LICENSE)',
                            encoding='utf-8')
            self.assertEqual(check_docs.markdown_links(path),
                             ['https://img.example/badge', 'LICENSE'])

    def test_absolute_pages_links_validate_routes_and_anchors_for_both_bases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / 'site'
            site.mkdir()
            (site / 'index.html').write_text('<h1 id="setup">Setup</h1>',
                                            encoding='utf-8')
            readme = root / 'README.md'
            for base in ('/', '/Cryptseal/'):
                for target, error in (
                    ('https://SteveOberst.github.io/Cryptseal/#setup', None),
                    ('https://SteveOberst.github.io/Cryptseal/#missing', 'anchor'),
                    ('https://SteveOberst.github.io/Cryptseal/missing.html',
                     'local link'),
                    ('https://SteveOberst.github.io/Other/', 'outside'),
                    ('https://SteveOberst.github.io/Cryptseal/../README.md',
                     'local link'),
                ):
                    with self.subTest(base=base, target=target):
                        readme.write_text(f'[Docs]({target})', encoding='utf-8')
                        with patch.object(check_docs, 'ROOT', root), \
                             patch.object(check_docs, 'PROJECT_DOCUMENTS',
                                          ('README.md',)):
                            if error:
                                with self.assertRaisesRegex(ValueError, error):
                                    check_docs.links(site, base)
                            else:
                                check_docs.links(site, base)


if __name__ == '__main__':
    unittest.main()
