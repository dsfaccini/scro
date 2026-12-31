/**
 * The relay names the gate process serves (`proxy/docs/vault-relay.md` §1),
 * each a begin and a finish.
 */
import type { GateFence } from "../fence"
import type { AppServices } from "../runtime"
import { vaultSkipApprovalDone } from "../person-settings"
import { signInBegin, signInFinish } from "../signin"
import { approvalBegin, approvalFinish } from "./approval"
import { approvalsBegin, approvalsFinish } from "./approval-group"
import { auditExportBegin, auditExportFinish } from "./audit-export"
import {
  bundleActivateBegin,
  bundleActivateFinish,
  bundleRemoveBegin,
  bundleRemoveFinish,
  bundleTemplateBegin,
  bundleTemplateFinish,
} from "./bundles"
import { approvalDenyScopedBegin, approvalDenyScopedFinish } from "./deny-scoped"
import { vaultRoute } from "./http"
import { unfreezeBegin, unfreezeFinish } from "./lifts"
import { noticeRecoveryBegin, noticeRecoveryFinish } from "./notice-recovery"
import { policyBegin, policyFinish } from "./policy"

/** `POST /v1/vault/{name}`. */
export const vault = vaultRoute<Exclude<AppServices, GateFence>>({
  "approval.begin": approvalBegin,
  "approval.finish": approvalFinish,
  "approval.deny_scoped.begin": approvalDenyScopedBegin,
  "approval.deny_scoped.finish": approvalDenyScopedFinish,
  "approvals.begin": approvalsBegin,
  "approvals.finish": approvalsFinish,
  "policy.begin": policyBegin,
  "policy.finish": policyFinish,
  "unfreeze.begin": unfreezeBegin,
  "unfreeze.finish": unfreezeFinish,
  "notice-recovery.begin": noticeRecoveryBegin,
  "notice-recovery.finish": noticeRecoveryFinish,
  "audit_export.begin": auditExportBegin,
  "audit_export.finish": auditExportFinish,
  "bundle_template.begin": bundleTemplateBegin,
  "bundle_template.finish": bundleTemplateFinish,
  "bundle_activate.begin": bundleActivateBegin,
  "bundle_activate.finish": bundleActivateFinish,
  "bundle_remove.begin": bundleRemoveBegin,
  "bundle_remove.finish": bundleRemoveFinish,
  "signin.begin": signInBegin,
  "signin.finish": signInFinish,
  "settings.skip_approval_done": vaultSkipApprovalDone,
})
