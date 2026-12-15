import React from "react";
import { AuditReportView } from "@/components/audit-report-view";

export default async function PublicAuditReportPage({
  params,
}: {
  params: Promise<{ token: string }>;
}): Promise<React.ReactElement> {
  const { token } = await params;
  return <AuditReportView token={token} />;
}
