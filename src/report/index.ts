import type { AuditReport, ReportFormat } from "../types.js";
import { formatAuditTerminal, type TerminalFormatOptions } from "./terminal.js";
import { formatAuditMarkdown } from "./markdown.js";
import { formatSarifJson, type SarifOptions } from "./sarif.js";
import { generateHtmlReport } from "./html.js";

export * from "./terminal.js";
export * from "./markdown.js";
export * from "./sarif.js";
export * from "./html.js";

export function formatAuditReport(
  report: AuditReport,
  format: ReportFormat,
  options: TerminalFormatOptions & SarifOptions = {}
): string {
  switch (format) {
    case "terminal":
      return formatAuditTerminal(report, options);
    case "json":
      return `${JSON.stringify(report, null, 2)}\n`;
    case "markdown":
      return formatAuditMarkdown(report);
    case "sarif":
      return formatSarifJson({ security: report.security, diff: report.diff }, options);
    case "html":
      return generateHtmlReport(report);
  }
}
