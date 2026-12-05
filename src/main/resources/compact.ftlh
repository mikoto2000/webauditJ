<#assign execTitle=l("幹部向け報告","Executive report") techTitle=l("技術者向け報告","Technical report") title=executive?then(execTitle,techTitle) other=executive?then(techTitle,execTitle)>
<!doctype html><html lang="${r.metadata.language}"><meta charset="utf-8"><title>${title}</title><main><h1>${title}</h1>
<p>${t("The output limit required a compact report.")}</p><p>${readingSummary}</p>
<p>${l("不審なアクセス記録", "Suspicious access records")} ${r.summary.suspicious_requests?c} · ${l("事案", "Cases")} ${r.summary.findings?c} · ${l("うち優先確認", "Priority cases")} ${r.summary.priority_findings?c}</p>
<p><a href="${executive?then('technical-report.html','executive-summary.html')}">${other}</a> · <a href="manifest.json">${t("Manifest")}</a></p>
<#assign csvExports=r.csv_exports><#include "csv-coverage.ftlh"></main></html>
