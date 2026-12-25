// ESLint for the interface: the shared TypeScript, Svelte and Node presets from
// @jmerhar/frontend-config.
import { base } from "@jmerhar/frontend-config/eslint";
import { svelte } from "@jmerhar/frontend-config/eslint/svelte";

export default [...base({ ignores: ["public"] }), ...svelte()];
