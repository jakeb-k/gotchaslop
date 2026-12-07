import { useEffect, useState } from 'react'
import { router } from '@inertiajs/react'
import type {
  BlockedControlItemDto,
  DispositionSummaryDto,
  DossierBucketKey,
  DossierFindingItemDto,
} from '../../../app/audits/types.js'
import { KeyRotationAttestationPanel } from '../../features/remediations/KeyRotationAttestationPanel.js'
import { RemediationDrawer } from '../../features/remediations/RemediationDrawer.js'
import {
  ClassificationBadge,
  DispositionBadge,
  SeverityBadge,
  formatDispositionLabel,
  formatRemediationStatus,
} from './ClassificationBadge.js'
import { DispositionForm } from './DispositionForm.js'

function FindingMetadata({ finding }: { finding: DossierFindingItemDto }) {
  return (
    <dl className="mt-4 grid gap-2 text-xs text-slate-300 sm:grid-cols-2">
      {finding.location && (
        <div>
          <dt className="font-semibold text-slate-200">Where we saw it</dt>
          <dd className="mt-0.5 break-all">{finding.location}</dd>
        </div>
      )}
      <div>
        <dt className="font-semibold text-slate-200">What this check covered</dt>
        <dd className="mt-0.5">{finding.evidenceBoundary}</dd>
      </div>
      <div>
        <dt className="font-semibold text-slate-200">Reference</dt>
        <dd className="mt-0.5">
          {finding.sourceCitation}
          {finding.sourceEffectiveDate ? ` (${finding.sourceEffectiveDate})` : ''}
        </dd>
      </div>
      {finding.secretFingerprintHmac && (
        <div>
          <dt className="font-semibold text-slate-200">Key Rotation Status</dt>
          <dd className="mt-0.5">
            {finding.rotationAttested ? '[OK] Key rotation recorded' : '[!] Key rotation pending'}
          </dd>
        </div>
      )}
      {finding.exclusions.length > 0 && (
        <div className="sm:col-span-2">
          <dt className="font-semibold text-slate-200">Scope &amp; Threshold Notes</dt>
          <dd className="mt-1">
            <ul className="list-disc space-y-0.5 pl-4 text-slate-300">
              {finding.exclusions.map((note, idx) => (
                <li key={`${finding.id}-excl-${idx}`}>{note}</li>
              ))}
            </ul>
          </dd>
        </div>
      )}
    </dl>
  )
}

function FindingReviewHistory({ dispositions }: { dispositions: DispositionSummaryDto[] }) {
  if (dispositions.length === 0) return null
  return (
    <div className="mt-4 border-t border-slate-800 pt-3">
      <p className="text-xs font-semibold text-slate-200">Review History</p>
      <ul className="mt-1.5 space-y-1 text-xs text-slate-300">
        {dispositions.map((item) => (
          <li key={item.id}>
            <span className="font-semibold text-slate-100">
              {formatDispositionLabel(item.disposition)}
            </span>
            : {item.rationale}
          </li>
        ))}
      </ul>
    </div>
  )
}

function FindingCard({
  finding,
  targetId,
}: {
  finding: DossierFindingItemDto
  targetId?: string
}) {
  const [dispositions, setDispositions] = useState<DispositionSummaryDto[]>(finding.dispositions)
  const latest = dispositions[0] ?? null

  useEffect(() => {
    setDispositions(finding.dispositions)
  }, [finding.dispositions])

  return (
    <article className="rounded-xl border border-slate-700 bg-slate-900 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <ClassificationBadge classification={finding.classification} />
            <SeverityBadge severity={finding.severity} />
            <DispositionBadge status={latest ? latest.disposition : 'open'} />
          </div>
          <h3 className="mt-3 text-base font-semibold text-white">{finding.title}</h3>
        </div>
        <span className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-200">
          {finding.ruleId} v{finding.ruleVersion}
        </span>
      </div>

      <p className="mt-2 text-sm leading-relaxed text-slate-200">{finding.summary}</p>
      {finding.evidenceSnippet && (
        <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100">
          <code>{finding.evidenceSnippet}</code>
        </pre>
      )}
      <FindingMetadata finding={finding} />

      <RemediationDrawer
        finding={finding}
        onPlanUpdated={() => {
          router.reload({ only: ['buckets', 'fixPrSummary'] })
        }}
      />

      {finding.remediationPlan?.prUrl && (
        <p className="mt-3 text-sm">
          <a
            href={finding.remediationPlan.prUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-10 items-center font-semibold text-sky-300 underline underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            View Fix PR ({formatRemediationStatus(finding.remediationPlan.status)})
            <span className="sr-only"> (opens in new tab)</span>
          </a>
        </p>
      )}

      {finding.secretFingerprintHmac && targetId && (
        <KeyRotationAttestationPanel
          targetId={targetId}
          findingId={finding.id}
          secretFingerprintHmac={finding.secretFingerprintHmac}
          secretFingerprints={finding.secretFingerprints}
          initiallyAttested={finding.rotationAttested}
          onAttested={() => {
            router.reload({ only: ['buckets', 'pendingKeyRotationsCount', 'rerunDiff'] })
          }}
        />
      )}

      <FindingReviewHistory dispositions={dispositions} />

      <DispositionForm
        findingId={finding.id}
        initialDisposition={latest}
        onSaved={(saved) => setDispositions((prev) => [saved, ...prev])}
      />
    </article>
  )
}

interface DossierBucketSectionProps {
  bucketKey: DossierBucketKey
  title: string
  description: string
  emptyMessage: string
  targetId?: string
  findings?: DossierFindingItemDto[]
  blockedItems?: BlockedControlItemDto[]
}

export function DossierBucketSection({
  bucketKey,
  title,
  description,
  emptyMessage,
  targetId,
  findings = [],
  blockedItems = [],
}: DossierBucketSectionProps) {
  const headingId = `bucket-heading-${bucketKey}`
  const totalCount =
    bucketKey === 'blocked_by_target_control' ? blockedItems.length : findings.length

  return (
    <section
      id={`bucket-${bucketKey}`}
      aria-labelledby={headingId}
      className="rounded-xl border border-slate-800 bg-slate-900/50 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id={headingId} className="text-xl font-semibold text-white">
            {title}
          </h2>
          <p className="mt-1 text-sm text-slate-300">{description}</p>
        </div>
        <span className="rounded-full border border-slate-700 bg-slate-950 px-3 py-1 text-xs font-semibold text-slate-100">
          {totalCount} {totalCount === 1 ? 'item' : 'items'}
        </span>
      </div>

      {totalCount === 0 ? (
        <p className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-sm text-slate-300">
          {emptyMessage}
        </p>
      ) : bucketKey === 'blocked_by_target_control' ? (
        <div className="mt-4 space-y-4">
          {blockedItems.map((item) => (
            <article
              key={item.id}
              className="rounded-xl border border-orange-400/50 bg-orange-950/30 p-5"
            >
              <ClassificationBadge classification="blocked_by_target_control" />
              <h3 className="mt-3 text-base font-semibold text-white">{item.title}</h3>
              <p className="mt-2 text-sm text-slate-200">{item.summary}</p>
              <p className="mt-2 text-xs text-slate-300">
                <strong className="font-semibold text-slate-100">What to try next:</strong>{' '}
                {item.guidance}
              </p>
            </article>
          ))}
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          {findings.map((finding) => (
            <FindingCard key={finding.id} finding={finding} targetId={targetId} />
          ))}
        </div>
      )}
    </section>
  )
}
