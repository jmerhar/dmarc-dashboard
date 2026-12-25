<!--
  @component
  A state in its status colour, always with an icon and its label so that it is never told by
  colour alone: a policy, a readiness verdict, an alert's kind, a finding's severity.
-->
<script lang="ts">
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleMinus from "@lucide/svelte/icons/circle-minus";
  import CircleX from "@lucide/svelte/icons/circle-x";
  import TriangleAlert from "@lucide/svelte/icons/triangle-alert";
  import type { Status } from "../lib/labels";

  let { status, prefix = "" }: { status: Status; /** Words before the label, such as "Policy:". */ prefix?: string } =
    $props();

  const ICONS = { good: CircleCheck, warn: TriangleAlert, bad: CircleX, neutral: CircleMinus };
  const Icon = $derived(ICONS[status.tone]);
</script>

<span class="badge {status.tone}"
  ><Icon size={14} aria-hidden="true" />{#if prefix}<span class="sr-only">{prefix}</span>{/if}{status.label}</span
>
