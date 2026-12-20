/**
 * Cooperative pause for pre-binding background writers (initial paired-setup adoption window).
 * While paused, pollers that would write Gate DB rows counted by the first-setup pristine check
 * skip their write cycle; work resumes from durable cursors afterward, so nothing is lost.
 */
let pauseCount = 0

export const pauseBackgroundIngest = (): void => {
  pauseCount += 1
}

export const resumeBackgroundIngest = (): void => {
  pauseCount = Math.max(0, pauseCount - 1)
}

export const backgroundIngestPaused = (): boolean => pauseCount > 0
