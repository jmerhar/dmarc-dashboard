import "@testing-library/jest-dom/vitest";

// jsdom has no layout, and no ResizeObserver, which Svelte's bind:clientWidth uses; a chart
// measured as zero wide draws at its own fallback width.
globalThis.ResizeObserver ??= class {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
};
