import unittest

from contrib.check_docker_security import fixed_docker_release, fixed_go_runtime


class TestDockerBuildSecurity(unittest.TestCase):
    def test_registry_security_release_floor(self):
        for version in ('29.9.2', '29.10.0', '30.0.0'):
            with self.subTest(version=version):
                self.assertTrue(fixed_docker_release(version))
        for version in ('29.1.3', '29.8.2', '29.9.1', '29.9.2-rc1', '', None):
            with self.subTest(version=version):
                self.assertFalse(fixed_docker_release(version))

    def test_fixed_release_branches(self):
        # The vendor fix was released on two branches with different patch
        # numbers. A single lexicographic minimum would accept vulnerable 1.27.
        for version in ('go1.26.10', 'go1.26.11', 'go1.27.3', 'go1.27.4', 'go1.28.0'):
            with self.subTest(version=version):
                self.assertTrue(fixed_go_runtime(version))

    def test_vulnerable_and_unverifiable_runtimes_rejected(self):
        for version in (
            'go1.24.4', 'go1.25.14', 'go1.26.9', 'go1.27.0', 'go1.27.2',
            'devel go1.28', 'go1.28rc1', 'go1.27.3rc1', '', None,
        ):
            with self.subTest(version=version):
                self.assertFalse(fixed_go_runtime(version))
