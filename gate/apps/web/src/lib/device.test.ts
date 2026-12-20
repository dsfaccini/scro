import { assert, describe, it } from "@effect/vitest"
import { desktopClass, deviceName } from "./device"

describe("desktopClass", () => {
  it("tells a laptop browser from a phone or tablet, an iPad's Mac user agent included", () => {
    const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
    assert.isTrue(desktopClass(mac, 0))
    assert.isFalse(desktopClass(mac, 5))
    assert.isTrue(desktopClass("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156.0 Safari/537.36", 0))
    assert.isFalse(desktopClass("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148", 5))
    assert.isFalse(desktopClass("Mozilla/5.0 (Linux; Android 15; Pixel 9) Chrome/156.0 Mobile Safari/537.36", 5))
  })
})

describe("deviceName", () => {
  it("spar-10 §3: names the browser and the system a notification device's User-Agent reports", () => {
    const names = [
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0 Mobile/15E148 Safari/604.1",
      "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Mobile Safari/537.36",
      "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0 Mobile Safari/537.36",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36 Edg/141.0",
      "Mozilla/5.0 (X11; Linux x86_64; rv:142.0) Gecko/20100101 Firefox/142.0",
      "curl/8.9",
    ].map(deviceName)
    assert.deepStrictEqual(names, [
      "Safari on iPhone",
      "Chrome on iPhone",
      "Chrome on Android",
      "Samsung Internet on Android",
      "Safari on macOS",
      "Edge on Windows",
      "Firefox on Linux",
      "A browser on an unknown system",
    ])
    assert.strictEqual(deviceName(null), "A device that turned notifications on before scro kept browser names")
  })
})
