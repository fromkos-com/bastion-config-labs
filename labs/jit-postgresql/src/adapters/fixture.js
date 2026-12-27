import { zipSync, strToU8 } from 'fflate';
import { sha } from './state.js';
// Generated synthetic rows only. No production connection or standalone DBA password is accepted.
export function syntheticFixture() {
  const sql=`--liquibase formatted sql\n--changeset bastion-labs:synthetic-payments-1\nCREATE TABLE public.lab_payments (transaction_id text PRIMARY KEY, status text NOT NULL, restricted_note text NOT NULL);\nINSERT INTO public.lab_payments VALUES ('lab-tx-001','SETTLED','synthetic-private'),('lab-tx-002','PENDING','synthetic-private');\n`;
  const changelog=`<?xml version="1.0" encoding="UTF-8"?>
<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.liquibase.org/xml/ns/dbchangelog http://www.liquibase.org/xml/ns/dbchangelog/dbchangelog-4.20.xsd">
  <include file="payments.sql" relativeToChangelogFile="true"/>
</databaseChangeLog>`;
  const bytes=Buffer.from(zipSync({'changelog/db.changelog-master.xml':strToU8(changelog),'changelog/payments.sql':strToU8(sql)},{level:6,mtime:new Date(2026,0,1)}));
  return {bytes,sha256:sha(bytes),database_rows:'synthetic_only',minimum_physical_yubikeys:2};
}
export const fixtureSql=Object.freeze({
  select:"SELECT transaction_id, status FROM public.lab_payments ORDER BY transaction_id",
  update:"UPDATE public.lab_payments SET status='CHANGED' WHERE transaction_id='lab-tx-001'",
  restricted:'SELECT restricted_note FROM public.lab_payments',
  side_effect:"SELECT pg_catalog.set_config('application_name','lab-side-effect',false)",
});
export const expectedRows=[['lab-tx-001','SETTLED'],['lab-tx-002','PENDING']];
