"""Check that the simulation launcher cannot accidentally select production."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('macos_simulated', Path(__file__).with_name('run_macos_simulated.py'))
simulation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(simulation)


class SimulationIsolationTests(unittest.TestCase):
    def test_production_library_is_refused_before_staging_or_loading(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / 'libcryptseal.dylib'
            library.write_bytes(b'production-library-without-fixture-marker')
            destination = root / 'work'
            with self.assertRaisesRegex(ValueError, 'without the test-fixture marker'):
                simulation.stage_library(library, destination)
            self.assertFalse(destination.exists())

    def test_marked_library_is_staged_with_the_owning_python_api(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / 'libcryptseal.dylib'
            library.write_bytes(b'simulated-library ' + simulation.MARKER)
            destination = root / 'work'
            package = simulation.stage_library(library, destination) / 'cryptseal'
            self.assertEqual((package / 'libcryptseal.dylib').read_bytes(), library.read_bytes())
            self.assertTrue((package / '__init__.py').is_file())
            self.assertTrue((package / '_model.py').is_file())
            self.assertTrue((package / '_runtime.py').is_file())
            compile((package/'__init__.py').read_text(), 'generated package', 'exec')


if __name__ == '__main__':
    unittest.main()
