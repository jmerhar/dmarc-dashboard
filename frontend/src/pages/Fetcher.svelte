<!--
  @component
  The fetcher, the process that reads the mailbox and checks DNS: how the mailbox answered last,
  how often it is read, its recent rounds and the messages they read, and how far into each
  folder it has got. It can be asked to fetch or check DNS now. Refreshes itself every minute
  while visible.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import MailboxBanner from "../components/MailboxBanner.svelte";
  import ShowMore from "../components/ShowMore.svelte";
  import StatusBadge from "../components/StatusBadge.svelte";
  import WorkButton from "../components/WorkButton.svelte";
  import type { Api, Fetcher, Mailbox } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, counted, moment } from "../lib/format";
  import { messageOutcome, runState } from "../lib/labels";
  import { latest } from "../lib/latest";
  import { live } from "../lib/live";

  let { api }: { api: Api } = $props();

  let data = $state<Fetcher | null>(null);
  let loading = $state(false);
  let error = $state("");

  const requests = latest();

  async function load(): Promise<void> {
    const current = requests.next();
    loading = true;
    try {
      const answer = await api.fetcherStatus();
      if (!current()) return;
      data = answer;
      error = "";
    } catch (failure) {
      if (current()) error = errorMessage(failure);
    } finally {
      if (current()) loading = false;
    }
  }

  onMount(() => live(load));

  /** The fetcher's view of the mailbox, in the shape the banner reads. */
  const mailbox = $derived(
    data
      ? ({
          configured: data.configured,
          password_unreadable: data.password_unreadable,
          status: data.mail_status,
          error: data.mail_error,
        } as Mailbox)
      : null,
  );
</script>

<h1 tabindex="-1">Fetcher</h1>
{#if error}<p role="alert">{error}</p>{/if}

{#if data}
  <div class:refreshing={loading}>
    {#if mailbox}<MailboxBanner {mailbox} />{/if}
    <section class="card" aria-labelledby="mailbox-heading">
      <h2 id="mailbox-heading">Mailbox</h2>
      <p>
        <StatusBadge status={runState(data.configured ? data.mail_status : "not_configured")} prefix="Mailbox:" />
        {#if data.mail_checked_at}<small>Last read {moment(data.mail_checked_at)}</small>{/if}
      </p>
      <p>Read every {counted(data.fetch_interval_minutes, "minute")}; DNS is checked once a day.</p>
      <div class="actions">
        <WorkButton
          {api}
          kind="fetch"
          pending={data.pending.includes("fetch")}
          settled={data.mail_checked_at}
          onRequested={() => void load()}
        />
        <WorkButton {api} kind="dns" secondary pending={data.pending.includes("dns")} onRequested={() => void load()} />
      </div>
    </section>

    <section class="card" aria-labelledby="runs-heading">
      <h2 id="runs-heading">Recent rounds</h2>
      {#if data.runs.length === 0}
        <p class="muted">The fetcher has not run yet.</p>
      {:else}
        <ShowMore items={data.runs}>
          {#snippet children(runs)}
            <div class="table-scroll">
              <table class="grid">
                <thead>
                  <tr>
                    <th scope="col">Started</th>
                    <th scope="col">Status</th>
                    <th scope="col" class="num">Messages</th>
                    <th scope="col" class="num">New reports</th>
                    <th scope="col" class="num">Duplicates</th>
                    <th scope="col" class="num">Failed</th>
                    <th scope="col">Error</th>
                  </tr>
                </thead>
                <tbody>
                  {#each runs as run (run.id)}
                    <tr>
                      <th scope="row" class="nowrap">{moment(run.started_at)}<br /><small>{run.trigger}</small></th>
                      <td><StatusBadge status={runState(run.status)} /></td>
                      <td class="num">{count(run.messages)}</td>
                      <td class="num">{count(run.reports_new)}</td>
                      <td class="num">{count(run.reports_duplicate)}</td>
                      <td class="num" class:neg={run.failures > 0}>{count(run.failures)}</td>
                      <td>{run.error ?? ""}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/snippet}
        </ShowMore>
      {/if}
    </section>

    <section class="card" aria-labelledby="messages-heading">
      <h2 id="messages-heading">Recent messages</h2>
      {#if data.messages.length === 0}
        <p class="muted">No messages read yet.</p>
      {:else}
        <ShowMore items={data.messages}>
          {#snippet children(messages)}
            <div class="table-scroll">
              <table class="grid">
                <thead>
                  <tr>
                    <th scope="col">Read</th>
                    <th scope="col">Folder</th>
                    <th scope="col">Subject</th>
                    <th scope="col">Outcome</th>
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {#each messages as message, index (index)}
                    <tr>
                      <th scope="row" class="nowrap">{moment(message.seen_at)}</th>
                      <td>{message.folder}</td>
                      <td>{message.subject ?? "(no subject)"}</td>
                      <td class="nowrap">
                        <StatusBadge status={messageOutcome(message.outcome)} />
                        {#if message.reports > 0}<small>{counted(message.reports, "report")}</small>{/if}
                      </td>
                      <td>{message.detail ?? ""}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/snippet}
        </ShowMore>
      {/if}
    </section>

    <section class="card" aria-labelledby="folders-heading">
      <h2 id="folders-heading">Folders</h2>
      {#if data.folders.length === 0}
        <p class="muted">No folder read yet.</p>
      {:else}
        <div class="table-scroll">
          <table class="grid">
            <thead>
              <tr><th scope="col">Folder</th><th scope="col" class="num">Read up to message</th><th scope="col">Updated</th></tr>
            </thead>
            <tbody>
              {#each data.folders as folder (folder.folder)}
                <tr>
                  <th scope="row">{folder.folder}</th>
                  <td class="num">{count(folder.last_uid)}</td>
                  <td class="nowrap">{moment(folder.updated_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  </div>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}
