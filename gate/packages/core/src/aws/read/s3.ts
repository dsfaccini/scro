/**
 * The S3 operation matcher (`gate/docs/design/aws-gate.md` §3, "S3 operation
 * matcher"). Grouping S3's operations by method, path template and literal
 * query keys gives 13 groups of two or more; the matcher tells each apart by
 * the members the request carries and refuses what it cannot, since the
 * dangerous direction is a key the gate routes on but S3 ignores.
 */
import type { AwsOperation, AwsServiceModel } from "../model"
import { refuse } from "./refusal"
import {
  hasLiterals,
  headerMemberNames,
  inputShape,
  matchTemplate,
  membersAt,
  parseTemplate,
  type RequestTemplate,
} from "./rest"
import type { CallUrl, QueryPair } from "./url"
import { pathSegments } from "./url"

/**
 * Deprecated operations that send the same request as their current one: the
 * matcher reads the current one (§3, matcher step 2).
 */
export const s3Aliases: Readonly<Record<string, string>> = {
  GetBucketLifecycle: "GetBucketLifecycleConfiguration",
  PutBucketLifecycle: "PutBucketLifecycleConfiguration",
  GetBucketNotification: "GetBucketNotificationConfiguration",
  PutBucketNotification: "PutBucketNotificationConfiguration",
}

/**
 * Operations whose hosts are outside the sigv4 host table: the directory
 * bucket operations, and any operation with a `hostPrefix`
 * (`WriteGetObjectResponse`, S3 Object Lambda's).
 */
export const s3OffTable: ReadonlyArray<string> = ["ListDirectoryBuckets", "CreateSession"]

/** Suffixes S3 reserves for access points and other bucket types ([bucket naming rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html)). */
export const reservedBucketSuffixes: ReadonlyArray<string> = ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"]

/** A general purpose bucket name as S3 names them today. */
const bucketName = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/

export interface S3Route {
  readonly operation: AwsOperation
  readonly template: RequestTemplate
}

/** The matcher's operation set: the S3 model's less the off-table operations and the aliases. */
export const s3Routes = (model: AwsServiceModel): ReadonlyArray<S3Route> =>
  model.operations
    .filter((op) => !s3OffTable.includes(op.name) && op.hostPrefix === undefined && s3Aliases[op.name] === undefined)
    .map((operation) => ({ operation, template: parseTemplate(operation.http.requestUri) }))

const routesMemo = new WeakMap<AwsServiceModel, ReadonlyArray<S3Route>>()
const routesOf = (model: AwsServiceModel): ReadonlyArray<S3Route> => {
  const known = routesMemo.get(model)
  if (known !== undefined) return known
  const routes = s3Routes(model)
  routesMemo.set(model, routes)
  return routes
}

export interface S3Target {
  /** The bucket, from the host when virtual-hosted, else the path's first segment; `undefined` for `GET /`. */
  readonly bucket: string | undefined
  /** The path segments the templates match, the bucket first. */
  readonly segments: ReadonlyArray<string>
}

/** Bucket and key: `{bucket}.s3[.{r}].amazonaws.com` is virtual-hosted, `s3[.{r}].amazonaws.com` path style. */
export const s3Target = (url: CallUrl): S3Target => {
  const labels = url.host.split(".")
  const path = pathSegments(url.path, false)
  let bucket: string | undefined
  let segments: ReadonlyArray<string>
  if (labels[0] === "s3") {
    bucket = path[0]
    segments = path
  } else if (labels[1] === "s3") {
    bucket = labels[0]
    segments = [labels[0] ?? "", ...path]
  } else return refuse("bad-url", "the host is not an S3 host")
  if (bucket !== undefined) {
    const lower = bucket.toLowerCase()
    if (reservedBucketSuffixes.some((s) => lower.endsWith(s))) {
      return refuse("reserved-bucket", "the bucket name ends with a suffix S3 reserves for access points and other bucket types")
    }
    if (!bucketName.test(bucket)) return refuse("bad-value", "not a general purpose bucket name")
  }
  return { bucket, segments }
}

const nonEmpty = (v: string | undefined): boolean => v !== undefined && v !== ""

/**
 * The one S3 operation the request is:
 *
 * 1. candidates: the method and path template match, every literal
 *    subresource key is present (bare, or with its exact value, in the
 *    model's case), and every required `uri`, `querystring` and `header`
 *    member is present and non-empty;
 * 2. a candidate drops out when the request carries a query key that is
 *    neither one of its literal keys, one of its `querystring` members, nor
 *    `x-id`, which never picks an operation;
 * 3. a candidate drops out when the request carries a header, even an
 *    empty one, that is a required member of another operation the method,
 *    path and literal keys match, and not a member of this one;
 * 4. exactly one left is the operation.
 */
export const matchS3 = (
  model: AwsServiceModel,
  method: string,
  target: S3Target,
  pairs: ReadonlyArray<QueryPair>,
  headers: Readonly<Record<string, string>>,
): S3Route => {
  const query = new Map(pairs.map((p) => [p.name, p]))
  const routed = routesOf(model).flatMap((route) => {
    if (route.operation.http.method !== method || !hasLiterals(route.template, pairs)) return []
    const labels = matchTemplate(route.template, target.segments)
    return labels === undefined ? [] : [{ ...route, labels }]
  })
  const candidates = routed.filter(({ operation, template, labels }) => {
    const shape = inputShape(model, operation)
    const required = new Set(shape?.required ?? [])
    for (const [member, ref] of membersAt(shape, "uri")) {
      if (required.has(member) && !nonEmpty(labels.get(ref.locationName ?? member))) return false
    }
    for (const [member, ref] of membersAt(shape, "querystring")) {
      if (required.has(member) && !nonEmpty(query.get(ref.locationName ?? member)?.value)) return false
    }
    for (const [member, ref] of membersAt(shape, "header")) {
      if (required.has(member) && !nonEmpty(headers[(ref.locationName ?? member).toLowerCase()])) return false
    }
    const keys = new Set([
      ...template.literals.map((l) => l.name),
      ...membersAt(shape, "querystring").map(([m, r]) => r.locationName ?? m),
      "x-id",
    ])
    return pairs.every((p) => keys.has(p.name))
  })
  const requiredHeaders = (route: S3Route): ReadonlyArray<string> => {
    const shape = inputShape(model, route.operation)
    const required = new Set(shape?.required ?? [])
    return membersAt(shape, "header")
      .filter(([m]) => required.has(m))
      .map(([m, r]) => (r.locationName ?? m).toLowerCase())
  }
  const left = candidates.filter((c) => {
    const own = headerMemberNames(model, c.operation)
    return !routed.some(
      (other) => other.operation !== c.operation && requiredHeaders(other).some((h) => headers[h] !== undefined && !own.has(h)),
    )
  })
  const [only, ...more] = left
  if (only === undefined) return refuse("no-s3-operation", "no S3 operation matches the request")
  if (more.length > 0) return refuse("no-s3-operation", "more than one S3 operation matches the request")
  return only
}
