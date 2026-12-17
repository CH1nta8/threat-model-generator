import json, os, shutil, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from threatmodel.cli import main
from threatmodel.model import ModelError, load_model
from threatmodel.render import diagram, markdown
from threatmodel.rules import analyze

SAMPLE = os.path.join(ROOT, "samples", "shop_system.json")


def model_file(obj):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "m.json")
    with open(p, "w") as fh:
        json.dump(obj, fh)
    return d, p


def base(**component_overrides):
    comp = {"id": "a", "name": "App", "type": "web_app", "exposure": "internal",
            "auth": "token", "data": "internal"}
    comp.update(component_overrides)
    return {"name": "t", "components": [comp], "flows": []}


class RuleTests(unittest.TestCase):
    def threats_for(self, obj):
        d, p = model_file(obj)
        self.addCleanup(shutil.rmtree, d)
        return analyze(load_model(p))

    def ids(self, threats):
        return {t.title for t in threats}

    def test_no_auth_on_internet_app_is_critical(self):
        t = self.threats_for(base(auth="none", exposure="internet", data="confidential"))
        spoof = [x for x in t if x.category == "S"]
        self.assertEqual(spoof[0].severity, "critical")

    def test_plain_http_flow_is_critical(self):
        obj = {"name": "t", "components": [
            {"id": "u", "name": "User", "type": "external_actor", "exposure": "internet", "auth": "n/a", "data": "public"},
            {"id": "a", "name": "App", "type": "api", "exposure": "internet", "auth": "token", "data": "internal"}],
            "flows": [{"id": "F", "source": "u", "target": "a", "protocol": "http"}]}
        t = self.threats_for(obj)
        self.assertTrue(any(x.severity == "critical" and x.category == "I" for x in t))

    def test_unencrypted_restricted_db_flagged(self):
        t = self.threats_for(base(type="database", encrypted_at_rest=False, data="restricted", auth="mfa"))
        self.assertTrue(any(x.category == "T" and "encryption" in x.title for x in t))

    def test_pii_in_logs_flagged(self):
        t = self.threats_for(base(logs_pii=True, data="confidential", auth="token"))
        self.assertTrue(any(x.category == "I" and "logs" in x.title for x in t))

    def test_strong_setup_has_no_auth_or_transport_threats(self):
        obj = {"name": "t", "components": [
            {"id": "u", "name": "User", "type": "external_actor", "exposure": "internet", "auth": "n/a", "data": "public"},
            {"id": "a", "name": "App", "type": "api", "exposure": "internal", "auth": "mfa",
             "data": "internal", "logs_pii": False}],
            "flows": [{"id": "F", "source": "u", "target": "a", "protocol": "https"}]}
        t = self.threats_for(obj)
        self.assertFalse(any(x.category == "S" for x in t))
        self.assertFalse(any(x.category == "I" and "HTTP" in x.title for x in t))


class ValidationTests(unittest.TestCase):
    def test_bad_type_rejected(self):
        d, p = model_file(base(type="spaceship"))
        self.addCleanup(shutil.rmtree, d)
        with self.assertRaises(ModelError):
            load_model(p)

    def test_flow_to_unknown_component_rejected(self):
        obj = base(); obj["flows"] = [{"id": "F", "source": "a", "target": "ghost", "protocol": "https"}]
        d, p = model_file(obj)
        self.addCleanup(shutil.rmtree, d)
        with self.assertRaises(ModelError):
            load_model(p)

    def test_duplicate_component_rejected(self):
        obj = base(); obj["components"].append(dict(obj["components"][0]))
        d, p = model_file(obj)
        self.addCleanup(shutil.rmtree, d)
        with self.assertRaises(ModelError):
            load_model(p)


class SampleAndRender(unittest.TestCase):
    def test_sample_produces_expected_categories(self):
        t = analyze(load_model(SAMPLE))
        cats = {x.category for x in t}
        self.assertTrue({"S", "T", "I", "D", "E"} <= cats, cats)
        self.assertGreater(len(t), 5)

    def test_markdown_and_mermaid_contain_expected_parts(self):
        m = load_model(SAMPLE)
        md = markdown(m, analyze(m))
        self.assertIn("```mermaid", md)
        self.assertIn("| Severity |", md)
        self.assertIn("## Limits of this model", md)
        self.assertIn("flowchart LR", diagram(m))

    def test_cli_writes_report_and_ci_exit_code(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        out = os.path.join(d, "r.md")
        self.assertEqual(main([SAMPLE, "-o", out]), 0)
        self.assertTrue(os.path.exists(out))
        self.assertEqual(main([SAMPLE, "--fail-on", "critical"]), 1)


if __name__ == "__main__":
    unittest.main()
