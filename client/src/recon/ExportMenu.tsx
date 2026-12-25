import Download from "lucide-react/dist/esm/icons/download";
import { toast } from "sonner";
import { assetsCsv, findingsCsv, graphGexf, hostList, stixBundle } from "@shared/recon/exports";
import type { SharedResult } from "@shared/recon/types";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { downloadReport, markdownReport, printableHtmlReport } from "@/lib/reportExport";
import type { ReconResult } from "./model";

export function ExportMenu({ result, disabled }: { result: ReconResult | null; disabled: boolean }) {
  const shared = result as SharedResult;
  const save = (suffix: string, mime: string, build: () => string) => {
    if (!result) return;
    downloadReport(`recongpt-${result.target?.normalized || "report"}`.replace(/[^a-z0-9.-]/gi, "-") + suffix, mime, build());
  };
  const print = () => {
    const page = window.open("", "_blank");
    if (!page || !result) { toast.error("Allow pop-ups for this site to open the printable report."); return; }
    page.document.write(printableHtmlReport(result)); page.document.close(); page.focus(); page.print();
  };
  return <DropdownMenu>
    <DropdownMenuTrigger asChild><button type="button" className="button" disabled={disabled}><Download size={16} /> Export</button></DropdownMenuTrigger>
    <DropdownMenuContent align="end">
      <DropdownMenuLabel>Report</DropdownMenuLabel>
      <DropdownMenuItem onSelect={() => save(".md", "text/markdown", () => markdownReport(result!))}>Markdown</DropdownMenuItem>
      <DropdownMenuItem onSelect={print}>Print or save as PDF</DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuLabel>Data</DropdownMenuLabel>
      <DropdownMenuItem onSelect={() => save("-findings.csv", "text/csv", () => findingsCsv(shared))}>Findings (CSV)</DropdownMenuItem>
      <DropdownMenuItem onSelect={() => save("-assets.csv", "text/csv", () => assetsCsv(shared))}>Assets (CSV)</DropdownMenuItem>
      <DropdownMenuItem onSelect={() => save("-hosts.txt", "text/plain", () => hostList(shared))}>Host list (TXT)</DropdownMenuItem>
      <DropdownMenuItem onSelect={() => save(".gexf", "application/xml", () => graphGexf(shared))}>Graph for Gephi (GEXF)</DropdownMenuItem>
      <DropdownMenuItem onSelect={() => save("-stix.json", "application/json", () => stixBundle(shared))}>STIX 2.1 bundle</DropdownMenuItem>
      <DropdownMenuItem onSelect={() => save(".json", "application/json", () => JSON.stringify(result, null, 2))}>Full record (JSON)</DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>;
}
