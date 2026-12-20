/** Every credential source `scro import` reads, in the order it lists and uploads them. One module per source. */
import type { CredentialSource } from "../source"
import { awsSource } from "./aws"
import { dotenvSource } from "./dotenv"
import { ghSource } from "./gh"

export const sources: ReadonlyArray<CredentialSource> = [dotenvSource, awsSource, ghSource]

/** The `--source` names. */
export const sourceIds = ["env", "aws", "gh"] as const
