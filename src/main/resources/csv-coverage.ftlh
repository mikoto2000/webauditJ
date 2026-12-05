<#if csvExports?has_content>
<section id="csv-export-coverage"><h2>${t("Output limit and CSV coverage")}</h2>
<p>${t("The output limit was reached. Each CSV contains the first reported number of eligible records, excluding the header. Eligible totals reflect input, spool and collection limits.")}</p>
<details><summary>${t("Written")} / ${t("Eligible")}</summary><table><thead><tr><th>CSV</th><th>${t("Written")}</th><th>${t("Eligible")}</th><th>${t("Export status")}</th><th>${t("Last included source row")}</th></tr></thead><tbody>
<#list csvExports as csv><tr><td><a href="${csv.path}">${csv.path}</a></td><td>${csv.rows_written?c}</td><td>${csv.rows_total?c}</td><td><#if csv.truncated>${t("Truncated by output limit")}<#else>${t("All eligible records")}</#if></td><td><#if csv.last_source_line?has_content>${csv.last_source_file}:${csv.last_source_line}<#else>—</#if></td></tr></#list>
</tbody></table></details></section></#if>
