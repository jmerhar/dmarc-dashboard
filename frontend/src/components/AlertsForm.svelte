<!--
  @component
  Where alerts are sent (an Apprise URL), whether resolved alerts are announced too, and, when
  `thresholds` is set, the numbers that raise them. A saved URL is shown with its secrets hidden
  and kept unless it is changed; an empty URL turns notifications off. Shared by the setup wizard
  and the settings page.
-->
<script lang="ts">
  import { untrack, type Snippet } from "svelte";
  import type { Alerts, AlertsIn, Api } from "../lib/api";
  import { errorMessage } from "../lib/errors";

  let {
    api,
    alerts = null,
    thresholds = false,
    submitLabel = "Save",
    onSaved,
    actions,
  }: {
    api: Api;
    /** The alert settings as saved, or null before any are. */
    alerts?: Alerts | null;
    /** Whether to show and save the thresholds. */
    thresholds?: boolean;
    submitLabel?: string;
    onSaved: (alerts: Alerts) => void;
    actions?: Snippet;
  } = $props();

  // The form starts from the saved settings, and is the person's to change from there.
  const saved = untrack(() => alerts);
  let current = $state(saved);
  /** Whether the URL is being typed, rather than the saved one kept. */
  let editing = $state(!saved?.notify_url_set || !!saved?.notify_url_unreadable);
  let url = $state("");
  let notifyResolved = $state(saved?.notify_resolved ?? false);
  const values = $state<Record<string, number | null>>(
    Object.fromEntries((saved?.thresholds ?? []).map((row) => [row.name, row.value])),
  );

  let busy = $state(false);
  let error = $state("");
  let notice = $state("");

  /** The form as the API takes it: the saved URL kept unless one is being typed. */
  function body(): AlertsIn {
    const overrides: Record<string, number> = {};
    if (thresholds) {
      for (const row of current?.thresholds ?? []) overrides[row.name] = values[row.name] ?? row.default;
    }
    return { notify_url: editing ? url.trim() : null, notify_resolved: notifyResolved, thresholds: overrides };
  }

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = notice = "";
    try {
      current = await api.saveAlerts(body());
      editing = !current.notify_url_set || current.notify_url_unreadable;
      url = "";
      onSaved(current);
    } catch (failure) {
      error = errorMessage(failure);
    } finally {
      busy = false;
    }
  }

  /** Send a test notification to the URL typed, or else to the saved one. */
  async function sendTest(): Promise<void> {
    error = notice = "";
    try {
      await api.testAlerts(editing && url.trim() ? url.trim() : null);
      notice = "Test notification sent.";
    } catch (failure) {
      error = errorMessage(failure);
    }
  }
</script>

<form class="card" onsubmit={save}>
  {#if current?.notify_url_unreadable}
    <p class="alert warn">The saved notification URL can no longer be read, so no alert is sent; enter it again.</p>
  {/if}
  {#if editing}
    <label>
      Notification URL
      <input bind:value={url} maxlength="2000" autocapitalize="none" spellcheck="false" placeholder="e.g. mailto://user:password@example.com" />
      <small>
        An Apprise URL for where alerts go: email, Slack, Telegram, ntfy and many more.
        <a href="https://github.com/caronc/apprise/wiki" target="_blank" rel="noopener noreferrer">How to write one</a>.
        {#if current?.notify_url_set}Leave it empty to turn notifications off.{/if}
      </small>
    </label>
    {#if current?.notify_url_set && !current.notify_url_unreadable}
      <button type="button" class="link" onclick={() => ((editing = false), (url = ""))}>Keep the saved URL</button>
    {/if}
  {:else}
    <div class="saved-url">
      <span class="what">
        <small>Notification URL</small>
        <code>{current?.notify_url}</code>
      </span>
      <button type="button" class="link" onclick={() => (editing = true)}>Change</button>
    </div>
  {/if}
  <label><input type="checkbox" bind:checked={notifyResolved} />Also notify when an alert resolves</label>
  {#if thresholds && current}
    <fieldset class="thresholds">
      <legend>Thresholds</legend>
      {#each current.thresholds as row (row.name)}
        <div class="threshold">
          <label>
            {row.label}
            <input
              type="number"
              min={row.minimum}
              max={row.maximum}
              step={row.integer ? 1 : "any"}
              bind:value={values[row.name]}
              required
            />
          </label>
          <small>
            Default {row.default}{#if values[row.name] !== row.default}
              · <button type="button" class="link" onclick={() => (values[row.name] = row.default)}>
                Reset to default<span class="sr-only">: {row.label}</span>
              </button>
            {/if}
          </small>
        </div>
      {/each}
    </fieldset>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
  {#if notice}<p role="status">{notice}</p>{/if}
  <div class="actions">
    <button type="submit" disabled={busy}>{busy ? "Saving…" : submitLabel}</button>
    <button type="button" class="secondary" onclick={sendTest}>Send a test</button>
    {@render actions?.()}
  </div>
</form>
