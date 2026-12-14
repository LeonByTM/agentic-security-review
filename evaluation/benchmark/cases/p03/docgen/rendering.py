from string import Template

from .templates_store import load_template


def render_document(template_name: str, context: dict) -> str:
    source = load_template(template_name.strip())
    return Template(source).substitute(context)
