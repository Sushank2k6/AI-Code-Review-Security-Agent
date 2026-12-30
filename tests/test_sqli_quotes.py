import unittest
from app import run_pipeline

class QuotedSqliTests(unittest.TestCase):
    def test_quote_inside_sql_string(self):
        for lang, code in (("python", "cursor.execute(\"SELECT * FROM u WHERE n = '\" + name + \"'\")\n"),
                           ("java", "st.executeQuery(\"SELECT * FROM u WHERE n = '\" + name + \"'\");\n")):
            self.assertIn("sqli", [f["rule"] for f in run_pipeline(code, lang)["findings"]], lang)

    def test_parameterized_is_clean(self):
        res = run_pipeline('cursor.execute("SELECT * FROM u WHERE n = %s", (name,))\n', "python")
        self.assertNotIn("sqli", [f["rule"] for f in res["findings"]])
