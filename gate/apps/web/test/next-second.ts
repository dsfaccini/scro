/**
 * Waits for the next whole second. An agent signature's timestamp is in whole
 * seconds, and the gate process refuses one from before it started
 * (`src/server/agent/signature.ts`), so an agent's call in the second it
 * started gets a 503. The margin covers a timer that fires early.
 */
export const nextSecond = () => new Promise<void>((resolve) => setTimeout(resolve, 1050 - (Date.now() % 1000)))
