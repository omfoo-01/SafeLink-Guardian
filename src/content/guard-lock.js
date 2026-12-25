/* Always registered, and runs after any *-off.js file: pins the remaining flags to "on" so a page cannot set them. */
for (const name of ['__sgFpOff', '__sgNotifOff', '__sgCanvasDetectOff', '__sgGpcOff']) {
  if (!Object.getOwnPropertyDescriptor(window, name) || Object.getOwnPropertyDescriptor(window, name).configurable) {
    Object.defineProperty(window, name, { value: false, writable: false, configurable: false });
  }
}
