import type { CSSProperties } from 'react'

type KineticTitleProps = {
  text: string
  as?: 'h1' | 'h2' | 'strong' | 'span'
  className?: string
}

type SignalTickerProps = {
  items: string[]
  className?: string
}

type TelemetryStat = {
  label: string
  value: string
}

type TelemetryRailProps = {
  items: TelemetryStat[]
  className?: string
}

export function KineticTitle({ text, as = 'h1', className = '' }: KineticTitleProps) {
  const Tag = as
  const words = text.trim().split(/\s+/)

  return (
    <Tag className={className ? `kinetic-title ${className}` : 'kinetic-title'} aria-label={text}>
      {words.map((word, wordIndex) => (
        <span key={`${word}-${wordIndex}`} className="kinetic-word">
          {Array.from(word).map((character, characterIndex) => (
            <span
              key={`${word}-${wordIndex}-${characterIndex}`}
              className="kinetic-char"
              style={{ '--char-index': wordIndex * 12 + characterIndex } as CSSProperties}
              aria-hidden="true"
            >
              {character}
            </span>
          ))}
        </span>
      ))}
    </Tag>
  )
}

export function SignalTicker({ items, className = '' }: SignalTickerProps) {
  const cleanItems = items.filter(Boolean)
  const doubledItems = cleanItems.length ? [...cleanItems, ...cleanItems] : []

  return (
    <div className={className ? `signal-ticker ${className}` : 'signal-ticker'} aria-label="Workspace telemetry">
      <div className="signal-ticker-track">
        {doubledItems.map((item, index) => (
          <span key={`${item}-${index}`} className="signal-ticker-item">
            {item}
          </span>
        ))}
      </div>
    </div>
  )
}

export function TelemetryRail({ items, className = '' }: TelemetryRailProps) {
  return (
    <div className={className ? `telemetry-rail ${className}` : 'telemetry-rail'}>
      {items.map((item) => (
        <article key={`${item.label}-${item.value}`} className="telemetry-rail-block">
          <span>{item.label}</span>
          <strong>{item.value}</strong>
        </article>
      ))}
    </div>
  )
}
