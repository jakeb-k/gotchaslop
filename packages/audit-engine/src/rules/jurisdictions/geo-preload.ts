import type { JurisdictionProfile } from '../../contracts.js'

export const GEO_PRELOAD_SCOPE_BOUNDARY_NOTE =
  'Geo-preload maps country/region request headers to a default v1 profile (AU, US-Federal, or US-CA) for UI convenience only; unsupported regions default safely to AU and require operator confirmation.'

export interface GeoPreloadResult {
  jurisdiction: JurisdictionProfile
  matchedCountry: string | null
  matchedRegion: string | null
  defaultedToFallback: boolean
  scopeBoundaryNote: string
}

const CALIFORNIA_REGION_CODES = new Set(['CA', 'US-CA', 'CALIFORNIA'])

export function preloadJurisdictionDetails(
  countryHeader?: string,
  regionHeader?: string
): GeoPreloadResult {
  const country = countryHeader?.trim().toUpperCase() || null
  const region = regionHeader?.trim().toUpperCase() || null

  if (country === 'AU') {
    return {
      jurisdiction: 'AU',
      matchedCountry: country,
      matchedRegion: region,
      defaultedToFallback: false,
      scopeBoundaryNote: GEO_PRELOAD_SCOPE_BOUNDARY_NOTE,
    }
  }

  if (country === 'US') {
    const isCalifornia = region !== null && CALIFORNIA_REGION_CODES.has(region)
    return {
      jurisdiction: isCalifornia ? 'US-CA' : 'US-Federal',
      matchedCountry: country,
      matchedRegion: region,
      defaultedToFallback: false,
      scopeBoundaryNote: GEO_PRELOAD_SCOPE_BOUNDARY_NOTE,
    }
  }

  return {
    jurisdiction: 'AU',
    matchedCountry: country,
    matchedRegion: region,
    defaultedToFallback: true,
    scopeBoundaryNote: GEO_PRELOAD_SCOPE_BOUNDARY_NOTE,
  }
}

export function preloadJurisdictionFromCountry(
  countryHeader?: string,
  regionHeader?: string
): JurisdictionProfile {
  return preloadJurisdictionDetails(countryHeader, regionHeader).jurisdiction
}
