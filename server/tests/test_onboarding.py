import unittest

from server import onboarding


class OnboardingTests(unittest.TestCase):
    origin = "https://relay.darknezz.dev"

    def test_page_contains_one_command_installers_and_steps(self):
        body = onboarding.page(self.origin)
        self.assertIn(self.origin, body)
        self.assertIn(f"irm {self.origin}/onboard/install.ps1 | iex", body)
        self.assertIn(f"curl -fsSL {self.origin}/onboard/install.sh | bash", body)
        self.assertIn("invite-redeem", body)
        self.assertIn("mcp-install", body)
        self.assertIn("trust-device", body)
        self.assertIn("load_channel_key", body)
        self.assertIn("send_file", body)

    def test_page_never_contains_invitation_codes_or_secrets(self):
        body = onboarding.page(self.origin)
        self.assertNotIn("relay_inv_", body)
        self.assertNotIn("proof", body)
        self.assertNotIn("code=", body)

    def test_install_scripts_preset_origin_and_configure_mcp(self):
        ps = onboarding.install_ps1(self.origin)
        sh = onboarding.install_sh(self.origin)
        for script in (ps, sh):
            self.assertIn(self.origin, script)
            self.assertIn("mcp-install", script)
            self.assertIn("--write", script)
            self.assertIn("invite-redeem", script)
        self.assertIn("$PackageSpec", ps)
        self.assertIn('PKG_SPEC="git+https://github.com/${REPO}.git@${REF}"', sh)
        self.assertIn("sys.maxsize > 2**32", ps)
        self.assertIn("-CommandType Application", ps)
        self.assertIn("Relay\\venv\\Scripts\\relayctl.exe", ps)

    def test_origin_is_escaped_in_generated_content(self):
        hostile = "https://example.test/x'y\"><script>"
        body = onboarding.page(hostile)
        self.assertNotIn(hostile, body)
        self.assertIn("&lt;script&gt;", body)
        ps = onboarding.install_ps1(hostile)
        sh = onboarding.install_sh(hostile)
        self.assertIn("''", ps)
        self.assertNotIn("x'y", ps)
        self.assertNotIn("x'y", sh)


if __name__ == "__main__":
    unittest.main()
