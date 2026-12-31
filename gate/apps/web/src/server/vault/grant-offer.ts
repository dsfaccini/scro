/**
 * The grant offer of an approval's render model (`proxy/docs/vault-relay.md`
 * §3, §5.2), for any gate: the widths the policy in force lets the person
 * grant for the one `ask` action, each with its scope at no limit and the
 * presenter's view. The vault page adds the limit the person picks, under
 * the offer's cap; the gate re-checks the result against the policy at
 * `approval.finish` (`checkedGrantWith`).
 */
import {
  canonicalJson,
  choiceCapOf,
  type GrantAudience,
  type GrantCap,
  type GrantChoice,
  type GrantLimit,
  type GrantOffer,
  type GrantPresentation,
  offerWithChoiceCaps,
  parseCanonicalJson,
} from "@scro/core"
import { Option, Result, Schema } from "effect"

/** The limit a choice's scope is built at; the page replaces it with the one the person picks. */
const anyLimit: GrantLimit = { minutes: 1, uses: 1 }

/**
 * The offer for one `ask` action: each width `scopeAt` builds a scope for,
 * shown by `present`, or `null` when the cap is `none` or no width fits.
 */
export const grantOfferWith = <W extends string, S extends { readonly limit: GrantLimit }>(input: {
  readonly action: string
  readonly cap: GrantCap
  readonly widths: ReadonlyArray<W>
  readonly capAt?: (width: W) => GrantCap
  readonly group?: { readonly id: string; readonly label: string } | undefined
  readonly scopeAt: (width: W, limit: GrantLimit) => S | undefined
  readonly present: (width: W, scope: S) => GrantPresentation
}): GrantOffer | null => {
  const { cap } = input
  if (cap === "none") return null
  const built = input.widths.flatMap((width) => {
    const widthCap = input.capAt === undefined ? cap : input.capAt(width)
    if (widthCap === "none") return []
    const scope = input.scopeAt(width, anyLimit)
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = input.present(width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({ action: input.action, choices: built, group: input.group })
}

/** A grant option the person picked on the approval page (approval-options §6.9): a choice of the offer, its minutes, optional uses, and optional audience. */
export interface ChosenGrant {
  readonly width: string
  readonly minutes: number
  readonly uses?: number | undefined
  readonly audience?: GrantAudience | undefined
}

/**
 * The offered choice a stored choice names. An older version stored a width
 * with a suffix when the person let CI, build and dependency files through;
 * it reads as the same width without them, which the vault page shows before
 * the tap, so the choice never turns into a silent approve once.
 */
const offeredChoiceOf = (offer: GrantOffer, width: string): GrantChoice | undefined => {
  const without = width.replace(/AndSensitive$/, "")
  return offer.choices.find((c) => c.width === width) ?? offer.choices.find((c) => c.width === without)
}

/**
 * The offer with the person's choice, which the vault page preselects: kept
 * only when the offer still holds that choice and its minutes (and optional
 * uses) fit the active choice's cap, else approve once.
 */
export const withChosen = (
  offer: GrantOffer | null,
  chosen: ChosenGrant | null,
  options?: { readonly includeUses?: boolean },
): GrantOffer | null => {
  if (offer === null || chosen === null) return offer
  const audience: GrantAudience | undefined = chosen.audience ?? (offer.group !== undefined ? "group" : undefined)
  const audienceOk = audience !== "group" || offer.group !== undefined
  const choice = offeredChoiceOf(offer, chosen.width)
  if (choice === undefined || !audienceOk) return offer
  const activeCap = choiceCapOf(offer, choice)
  const minutesOk = Number.isSafeInteger(chosen.minutes) && chosen.minutes >= 1 && chosen.minutes <= activeCap.minutes
  const usesOk = chosen.uses === undefined || (Number.isSafeInteger(chosen.uses) && chosen.uses >= 1 && chosen.uses <= activeCap.uses)
  const includeUses = options?.includeUses !== false
  return minutesOk && usesOk
    ? {
        ...offer,
        chosen: {
          width: choice.width,
          minutes: chosen.minutes,
          ...(includeUses && chosen.uses !== undefined ? { uses: chosen.uses } : {}),
          ...(audience === undefined ? {} : { audience }),
        },
      }
    : offer
}

/**
 * The grant the person signed as `text`, checked against the policy in
 * force: canonical JSON that decodes as the module's grant scope and equals,
 * byte for byte, what `expected` builds for its limit at one of the widths
 * `widthsOf` names for it. Anything else is refused with a message.
 */
export const checkedGrantWith = <S extends { readonly limit: GrantLimit }, W>(input: {
  readonly text: string
  readonly scope: Schema.Decoder<S>
  readonly widthsOf: (scope: S) => ReadonlyArray<W>
  readonly expected: (width: W, limit: GrantLimit) => Result.Result<S, string>
}): Result.Result<S, string> => {
  const parsed = parseCanonicalJson(input.text)
  if (Result.isFailure(parsed)) return Result.fail("The grant is not canonical JSON.")
  const scope = Schema.decodeUnknownOption(input.scope)(parsed.success)
  if (Option.isNone(scope)) return Result.fail("The grant is not a grant scope.")
  let refused: string | undefined
  for (const width of input.widthsOf(scope.value)) {
    const expected = input.expected(width, scope.value.limit)
    if (Result.isFailure(expected)) {
      refused ??= expected.failure
      continue
    }
    if (Result.getOrUndefined(canonicalJson(expected.success)) === input.text) return Result.succeed(expected.success)
  }
  return Result.fail(refused ?? "The policy in force does not allow this grant.")
}
