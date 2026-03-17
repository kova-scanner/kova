"""YAML output formatter."""
import yaml, json
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

class YamlFormatter(OutputPlugin):
    def format_name(self) -> str: return "yaml"
    def file_extension(self) -> str: return ".yaml"
    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        data = {
            "metadata": json.loads(metadata.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in findings
                        if options.include_false_positives or not (f.triage and f.triage.is_false_positive)],
        }
        return yaml.dump(data, default_flow_style=False, sort_keys=False)
