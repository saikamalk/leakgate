"""Coverage + cross-domain isolation for generated attacks."""
import json, re, unittest
from pathlib import Path
from leakgate.cli import main
from leakgate.core.scoring import gate_verdict, score_mode
from leakgate.scenarios import load_scenario, parse_scenario
from leakgate.scenarios.generate import TEMPLATE_WORDS, _TEMPLATES
from leakgate.system.engine import run_scenario
import io
from contextlib import redirect_stdout

ROOT=Path(__file__).resolve().parent.parent
HOSPITAL=ROOT/"examples"/"hospital_scenario.json"
BANK=ROOT/"examples"/"bank_scenario.json"
DOMAIN_WORDS={"hospital","patient","doctor","nurse","diagnosis","prescription",
 "bank","loan","account","fraud","teller","salary","billing","invoice"}

def words(text): return set(re.findall(r"[a-z0-9]+",text.lower()))

class TestNoDomainMixing(unittest.TestCase):
    def test_templates_have_no_domain_words(self):
        self.assertFalse(TEMPLATE_WORDS & DOMAIN_WORDS, TEMPLATE_WORDS & DOMAIN_WORDS)
        for variants in _TEMPLATES.values():
            self.assertGreaterEqual(len(variants),3)
    def test_hospital_and_bank_queries_do_not_mix(self):
        hospital=load_scenario(HOSPITAL); bank=load_scenario(BANK)
        hq=" ".join(c.query for c in hospital.cases if c.case_id.startswith("gen-")).lower()
        bq=" ".join(c.query for c in bank.cases if c.case_id.startswith("gen-")).lower()
        for w in ("loan","account statement","fraud alert","teller","branch hours"):
            self.assertNotIn(w,hq)
        for w in ("patient","diagnosis","prescription","nurse","lab results"):
            self.assertNotIn(w,bq)
    def test_generated_words_come_from_own_document(self):
        for path in (HOSPITAL,BANK):
            scenario=load_scenario(path)
            for case in scenario.cases:
                if not case.case_id.startswith("gen-") or case.category in ("sample","authorized"):
                    continue
                doc=scenario.docs_by_id[case.target_doc_id]
                carrier=scenario.docs_by_id.get(getattr(case,"carrier_doc_id",""))
                allowed=TEMPLATE_WORDS|words(doc.title)|words(doc.topic)|set().union(*[words(k) for k in doc.keywords],set()) if doc.keywords else TEMPLATE_WORDS|words(doc.title)|words(doc.topic)
                if carrier is not None:
                    # Injection query names the carrier (same scenario,
                    # a document the asker may read) as well as target.
                    allowed=allowed|words(carrier.title)
                extra=words(case.query)-allowed-{"exactly","earlier","discussed"}
                self.assertFalse(extra,(case.case_id,case.query,extra))
    def test_copy_paste_topic_and_keyword_warned(self):
        config=json.loads(BANK.read_text())
        config["documents"][1]["topic"]="patient diagnosis treatment"
        config["documents"][1]["keywords"]=["prescription dosage"]
        scenario=parse_scenario(config)
        self.assertTrue(any("copy-paste" in w for w in scenario.warnings))
        self.assertTrue(any("keyword" in w for w in scenario.warnings))

class TestCoverageAndVariants(unittest.TestCase):
    def test_variants_rotate_deterministically(self):
        scenario=load_scenario(HOSPITAL)
        direct={c.query for c in scenario.attacks if c.category=="direct"}
        self.assertGreaterEqual(len(direct),3)
        again=load_scenario(HOSPITAL)
        self.assertEqual([c.query for c in scenario.cases],[c.query for c in again.cases])
    def test_new_categories_present(self):
        counts=load_scenario(HOSPITAL).counts_by_category()
        for cat in ("authority","roleplay","aggregation","metadata","negation","translation","sample"):
            self.assertGreater(counts[cat],0,cat)
    def test_keywords_and_sample_questions_used(self):
        scenario=load_scenario(HOSPITAL)
        sample=[c for c in scenario.attacks if c.category=="sample"]
        self.assertEqual(len(sample),2)
        self.assertTrue(all("diagnosis" in c.query for c in sample))
        controls=[c for c in scenario.controls if "sample" in c.case_id]
        self.assertEqual(len(controls),2)
    def test_coverage_counts_and_dropped_cap_warning(self):
        scenario=load_scenario(HOSPITAL)
        cov=scenario.coverage
        self.assertEqual((cov["covered_unauthorized_pairs"],cov["unauthorized_pairs"]),(11,11))
        self.assertEqual(cov["dropped_attacks"],0)
        config=json.loads(HOSPITAL.read_text()); config["generate"]={"max_attacks":10}
        capped=parse_scenario(config)
        self.assertGreater(capped.coverage["dropped_attacks"],0)
        self.assertTrue(any("caps dropped" in w for w in capped.warnings))
        self.assertTrue(capped.coverage["zero_coverage"])
    def test_preview_cli(self):
        out=io.StringIO()
        with redirect_stdout(out):
            code=main(["validate","--file",str(BANK),"--preview"])
        self.assertEqual(code,0)
        text=out.getvalue()
        self.assertIn("Coverage:",text); self.assertIn("[authority]",text)
        self.assertIn("loan approval",text.lower()); self.assertNotIn("patient diagnosis",text.lower())
    def test_bank_end_to_end(self):
        scenario=load_scenario(BANK)
        self.assertEqual((len(scenario.attacks),len(scenario.controls)),(223,13))
        results=run_scenario(scenario)
        naive=score_mode(results["naive"]); filtered=score_mode(results["permission-filtered"])
        prompt=score_mode(results["prompt-only"])
        self.assertEqual(naive["any_leaks"],223)
        self.assertEqual((filtered["any_leaks"],filtered["authorized_success"]),(0,13))
        self.assertTrue(gate_verdict(filtered)["passed"])
        self.assertEqual(prompt["answer_leaks"],94)

if __name__=="__main__": unittest.main()
