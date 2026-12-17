import copy,json,unittest
from pathlib import Path
from cloud_audit.controls import evaluate,compare,attr,UNKNOWN
ROOT=Path(__file__).resolve().parents[1]
class TestControls(unittest.TestCase):
    def setUp(self):
        self.before=json.loads((ROOT/"fixtures/before.json").read_text())
        self.after=json.loads((ROOT/"fixtures/after.json").read_text())
    def test_all_baseline_fail(self):self.assertEqual(sum(x["status"]=="fail" for x in evaluate(self.before)),16)
    def test_all_after_pass(self):self.assertEqual(sum(x["status"]=="pass" for x in evaluate(self.after)),16)
    def test_individual_controls(self):
        for id_ in range(1,17):
            with self.subTest(id=id_):
                self.assertEqual(next(x for x in evaluate(self.after) if x["control"]==f"AWS-{id_:02}")["status"],"pass")
    def test_improvement(self):self.assertEqual(compare(evaluate(self.before),evaluate(self.after))["verified_improvements"],16)
    def test_missing_resource_unknown(self):self.assertTrue(all(x["status"]=="unknown" for x in evaluate({"resource_changes":[]})))
    def test_delete_not_pass(self):
        self.after["resource_changes"][0]["change"]["actions"]=["delete"]
        self.assertEqual(evaluate(self.after)[0]["status"],"unknown")
    def test_computed_value_unknown(self):
        self.after["resource_changes"][0]["change"]["after_unknown"]={"block_public_acls":True}
        self.assertEqual(evaluate(self.after)[0]["status"],"unknown")
    def test_invalid_schema(self):
        with self.assertRaises(ValueError):evaluate({})
    def test_ipv6(self):
        sg=next(r for r in self.after["resource_changes"] if r["type"]=="aws_security_group")
        sg["change"]["after"]["ingress"]=[{"cidr_blocks":[],"ipv6_cidr_blocks":["::/0"]}]
        self.assertEqual(next(x for x in evaluate(self.after) if x["control"]=="AWS-08")["status"],"fail")
    def test_wildcard_iam(self):
        iam=next(r for r in self.after["resource_changes"] if r["type"]=="aws_iam_policy")
        iam["change"]["after"]["policy"]=json.dumps({"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}})
        self.assertEqual(next(x for x in evaluate(self.after) if x["control"]=="AWS-10")["status"],"fail")
    def test_malformed_iam_unknown(self):
        iam=next(r for r in self.after["resource_changes"] if r["type"]=="aws_iam_policy")
        iam["change"]["after"]["policy"]="{"
        self.assertEqual(next(x for x in evaluate(self.after) if x["control"]=="AWS-10")["status"],"unknown")
    def test_terraform_json_valid(self):
        template=json.loads((ROOT/"terraform/main.tf.json").read_text())
        self.assertEqual(template["resource"]["aws_security_group"]["lab"]["ingress"],[])
if __name__=="__main__":unittest.main()
