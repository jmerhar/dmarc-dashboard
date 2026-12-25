<!--
  @component
  A domain's mail per day as stacked columns: the messages that passed DMARC at the bottom and
  those that failed on top, from one baseline. Pointing at a column, or moving through them with
  the arrow keys once the chart has focus, shows that day's figures, with how many of the failures
  receivers quarantined or rejected. Too many days to draw one each are grouped into runs.

  Reports arrive a day or two after the day they cover, so the days after `lastReportDay` are
  shaded as not reported yet rather than read as a drop in mail.

  The full chart has a value axis and a table of every day beneath it; `compact` draws a small one
  for an overview card, whose accessible name sums the period up instead.
-->
<script lang="ts">
  import type { DayPoint } from "../lib/api";
  import { bucketDays, column, niceMax, tick, type Bucket } from "../lib/chart";
  import { count, counted, dayRange, rate, shortDay, day as fullDay } from "../lib/format";

  let {
    days,
    label,
    lastReportDay = null,
    compact = false,
  }: {
    days: readonly DayPoint[];
    /** The day the latest report covers; the days after it have not been reported yet. */
    lastReportDay?: string | null;
    /** What the chart shows, for its accessible name: "Daily messages for example.com". */
    label: string;
    compact?: boolean;
  } = $props();

  /** The width the chart has, measured; a fixed one until it is (and where layout is absent). */
  let measured = $state(0);
  let active = $state<number | null>(null);

  const width = $derived(measured || (compact ? 280 : 640));
  const height = $derived(compact ? 56 : 200);
  const pad = $derived(compact ? { top: 2, right: 0, bottom: 2, left: 0 } : { top: 10, right: 4, bottom: 24, left: 44 });
  const plotWidth = $derived(width - pad.left - pad.right);
  const plotHeight = $derived(height - pad.top - pad.bottom);
  const baseline = $derived(pad.top + plotHeight);

  const buckets = $derived(bucketDays(days, Math.floor(plotWidth / 6)));
  const top = $derived(niceMax(Math.max(2, ...buckets.map((bucket) => bucket.messages))));
  const slot = $derived(plotWidth / Math.max(1, buckets.length));
  const barWidth = $derived(Math.max(1, Math.min(24, slot - 2)));
  /** Whether some of the bucket's days come after the latest report, so are not reported yet. */
  const late = (bucket: Bucket) => lastReportDay !== null && bucket.last > lastReportDay;
  /** The first column not wholly reported yet, or null when every one is. */
  const lateFrom = $derived.by(() => {
    const at = buckets.findIndex(late);
    return at < 0 ? null : at;
  });
  const total = $derived(days.reduce((sum, point) => sum + point.messages, 0));
  const passed = $derived(days.reduce((sum, point) => sum + point.aligned_pass, 0));
  const summary = $derived(
    days.length === 0
      ? `${label}: no days in the period.`
      : `${label}: ${counted(total, "message")} from ${fullDay(days[0]!.day)} to ${fullDay(days[days.length - 1]!.day)}, ${rate(total ? passed / total : null)} passed DMARC.` +
        (lastReportDay && lateFrom !== null ? ` Reports have arrived up to ${fullDay(lastReportDay)}.` : ""),
  );

  const scale = (value: number) => (value / top) * plotHeight;


  /** The column's two segments: the pass from the baseline, the fail above it after a 2px gap. */
  function segments(bucket: Bucket, index: number): { pass: string; fail: string } {
    const x = pad.left + index * slot + (slot - barWidth) / 2;
    const pass = scale(bucket.aligned_pass);
    const fail = scale(bucket.fail);
    const gap = pass > 0 && fail > 0 ? 2 : 0;
    return {
      pass: column(x, baseline, barWidth, pass, fail > 0 ? 0 : 4),
      fail: column(x, baseline - pass - gap, barWidth, Math.max(0, fail - gap)),
    };
  }

  function point(event: PointerEvent): void {
    const left = (event.currentTarget as SVGElement).getBoundingClientRect().left;
    const at = Math.floor((event.clientX - left - pad.left) / slot);
    active = at >= 0 && at < buckets.length ? at : null;
  }

  function key(event: KeyboardEvent): void {
    const last = buckets.length - 1;
    const moves: Record<string, number> = {
      ArrowRight: Math.min(last, (active ?? -1) + 1),
      ArrowLeft: Math.max(0, (active ?? last + 1) - 1),
      Home: 0,
      End: last,
    };
    if (event.key in moves) {
      event.preventDefault();
      active = moves[event.key]!;
    } else if (event.key === "Escape") active = null;
  }

  const shown = $derived(active === null ? null : buckets[active]);
  const ticks = $derived(compact ? [] : [0, top / 2, top]);
  const axisDays = $derived(
    compact || buckets.length === 0
      ? []
      : [
          { at: 0, text: shortDay(buckets[0]!.first), anchor: "start" },
          { at: buckets.length - 1, text: shortDay(buckets[buckets.length - 1]!.last), anchor: "end" },
        ],
  );
</script>

<figure class="daily" class:compact>
  {#if total === 0}
    <p class="muted empty-chart">No mail in this period.</p>
  {:else}
    <div class="chart-frame" bind:clientWidth={measured}>
      <!-- Focusable so the arrow keys can step through the days, as pointing does. -->
      <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
      <svg
        {width}
        {height}
        viewBox="0 0 {width} {height}"
        role="img"
        aria-label={summary}
        tabindex="0"
        onpointermove={point}
        onpointerleave={() => (active = null)}
        onkeydown={key}
        onblur={() => (active = null)}
      >
        {#each ticks as value (value)}
          <line class="grid" x1={pad.left} x2={width - pad.right} y1={baseline - scale(value)} y2={baseline - scale(value)} />
          <text class="tick" x={pad.left - 6} y={baseline - scale(value)} text-anchor="end" dominant-baseline="middle">{tick(value)}</text>
        {/each}
        {#if lateFrom !== null}
          <rect class="late" x={pad.left + lateFrom * slot} y={pad.top} width={(buckets.length - lateFrom) * slot} height={plotHeight} />
        {/if}
        {#if active !== null}
          <rect class="hover" x={pad.left + active * slot} y={pad.top} width={slot} height={plotHeight} />
        {/if}
        {#each buckets as bucket, index (bucket.first)}
          {@const shape = segments(bucket, index)}
          <g class:dim={active !== null && active !== index}>
            {#if shape.pass}<path class="pass" d={shape.pass} />{/if}
            {#if shape.fail}<path class="fail" d={shape.fail} />{/if}
          </g>
        {/each}
        {#if !compact}
          <line class="axis" x1={pad.left} x2={width - pad.right} y1={baseline} y2={baseline} />
        {/if}
        {#each axisDays as mark (mark.anchor)}
          <text class="tick" x={mark.anchor === "start" ? pad.left : width - pad.right} y={height - 6} text-anchor={mark.anchor}>{mark.text}</text>
        {/each}
      </svg>
      {#if shown}
        <div
          class="tooltip"
          role="status"
          style:left="{Math.min(Math.max(0, pad.left + (active! + 0.5) * slot), width)}px"
          class:flip={pad.left + (active! + 0.5) * slot > width / 2}
        >
          <div class="tooltip-head">{dayRange(shown.first, shown.last)}</div>
          <div><strong>{count(shown.messages)}</strong> {shown.messages === 1 ? "message" : "messages"}</div>
          <div><span class="key pass"></span><strong>{count(shown.aligned_pass)}</strong> passed ({rate(shown.messages ? shown.aligned_pass / shown.messages : null)})</div>
          <div><span class="key fail"></span><strong>{count(shown.fail)}</strong> failed</div>
          {#if shown.fail > 0}
            <div class="tooltip-foot">{count(shown.quarantine)} quarantined, {count(shown.reject)} rejected</div>
          {/if}
          {#if late(shown)}
            <div class="tooltip-foot">Not reported yet: reports usually arrive a day or two late.</div>
          {/if}
        </div>
      {/if}
    </div>
    <figcaption class="legend">
      <span><span class="swatch pass"></span>Passed DMARC</span>
      <span><span class="swatch fail"></span>Failed</span>
      {#if lateFrom !== null}<span><span class="swatch late"></span>Not reported yet</span>{/if}
    </figcaption>
    {#if !compact}
      <details class="chart-table">
        <summary>Show as a table</summary>
        <div class="table-scroll">
          <table class="grid">
            <caption class="sr-only">{label}</caption>
            <thead>
              <tr>
                <th scope="col">Day</th>
                <th scope="col" class="num">Messages</th>
                <th scope="col" class="num">Passed</th>
                <th scope="col" class="num">Failed</th>
                <th scope="col" class="num">Quarantined</th>
                <th scope="col" class="num">Rejected</th>
              </tr>
            </thead>
            <tbody>
              {#each days as point (point.day)}
                <tr>
                  <th scope="row" class="nowrap">{fullDay(point.day)}</th>
                  <td class="num">{count(point.messages)}</td>
                  <td class="num">{count(point.aligned_pass)}</td>
                  <td class="num">{count(point.fail)}</td>
                  <td class="num">{count(point.quarantine)}</td>
                  <td class="num">{count(point.reject)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </details>
    {/if}
  {/if}
</figure>
