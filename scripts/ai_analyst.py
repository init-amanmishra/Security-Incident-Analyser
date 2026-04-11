import json
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import OPENAI_API_KEY
from openai import OpenAI

client = OpenAI(api_key=OPENAI_API_KEY)

SYSTEM_PROMPT = """You are a cloud security analyst working in a SOC (Security Operations Center).
You will be given a security finding from an AWS environment.
Your job is to triage it quickly and respond in strict JSON format.

Rules:
- Be concise. SOC analysts don't have time for long explanations.
- risk_score: integer 1-10 (10 = most critical)
- false_positive: true only if you are confident this is benign
- recommendation: one or two sentences, actionable, specific to AWS
"""

USER_TEMPLATE = """Triage this AWS security finding:

Source: {source}
Severity: {severity}
Title: {title}
Detail: {detail}

Respond ONLY with this JSON structure:
{{
  "summary": "1-2 sentence plain English explanation of what happened",
  "risk_score": <1-10>,
  "false_positive": <true|false>,
  "false_positive_reason": "why this might be benign (only if false_positive is true)",
  "recommendation": "specific remediation step for an AWS engineer"
}}"""


def analyze(finding):
    prompt = USER_TEMPLATE.format(
        source=finding["source"],
        severity=finding["severity"],
        title=finding["title"],
        detail=json.dumps(finding["detail"], indent=2),
    )

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            max_tokens=512,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        )
        raw = response.choices[0].message.content.strip()
        return json.loads(raw)

    except json.JSONDecodeError:
        return {
            "summary": "AI analysis failed to parse response.",
            "risk_score": 5,
            "false_positive": False,
            "recommendation": "Review finding manually.",
        }
    except Exception as e:
        return {
            "summary": f"AI analysis error: {str(e)}",
            "risk_score": 5,
            "false_positive": False,
            "recommendation": "Review finding manually.",
        }
