export function evaluate({handoff}) {
  return {hint: handoff.ok ? 'inventory-reconciled' : 'review-required', normativeOutcome:null}
}
