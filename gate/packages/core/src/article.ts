/**
 * `word` after its indefinite article: `an OpenAI`, `an AWS`, `an xAI`,
 * `a GitHub`. A word that starts with a vowel letter takes "an", and so does
 * one that starts with x, read as "ex", as in xAI. Every preset's name and
 * title follows the rule; a word read otherwise, such as "user", would not.
 */
export const withArticle = (word: string): string => `${/^[aeioux]/i.test(word) ? "an" : "a"} ${word}`
