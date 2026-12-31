"""The template and the handler agree (text checks: the standard library has no YAML parser)."""

import os
import re
import unittest

from helpers import ROOT, app

def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


TEMPLATE = read("template.yaml")


class Template(unittest.TestCase):
    def test_collection_url_names_the_collection(self):
        url = re.search(r"CollectionUrl:\n.*\n\s+Value: (.*)", TEMPLATE).group(1)
        self.assertIn("${ReceiverUrl.FunctionUrl}" + app.COLLECTION.lstrip("/"), url)

    def test_environment_matches_the_handler(self):
        env = set(re.findall(r"^\s{10}([A-Z0-9_]+): ", TEMPLATE, re.M))
        used = set(re.findall(r'env(?:\.get)?[\[(]"([A-Z0-9_]+)"', read("src", "app.py")))
        self.assertEqual(env, used)

    def test_runtime(self):
        for line in ("Handler: app.handler", "Runtime: python3.13", "Architectures: [arm64]", "CodeUri: src/",
                     "AuthType: NONE", "Action: lambda:InvokeFunctionUrl", "FunctionUrlAuthType: NONE",
                     "Action: lambda:InvokeFunction", "InvokedViaFunctionUrl: true", "Schedule: rate(15 minutes)",
                     """Input: '{"sweep": true}'""", "AttributeName: expires", "PasswordLength: 48",
                     "ExcludePunctuation: true", f"Namespace: {app.NAMESPACE}", "MetricName: DroppedByCap"):
            self.assertIn(line, TEMPLATE)

    def test_outputs(self):
        outputs = TEMPLATE[TEMPLATE.index("\nOutputs:"):]
        for name in ("CollectionUrl", "TokenSecretArn", "TokenCommand", "RuleGroupArn", "IPv4SetArn", "IPv6SetArn"):
            self.assertIn(f"\n  {name}:", outputs)


if __name__ == "__main__":
    unittest.main()
