/* Registered only when the user turned the fingerprint shield off (or paused a site). Sets a flag the shield checks before it adds any noise. */
Object.defineProperty(window, '__sgFpOff', { value: true, configurable: true });
