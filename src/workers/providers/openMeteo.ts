import { BoundedLruMap } from '../../kernel/boundedCache';
import { fetchJsonWithTimeout } from './fetchUtil';

export interface GeoLocation {
  name: string;
  country: string;
  countryCode: string;
  latitude: number;
  longitude: number;
  source: 'open-meteo-geocoding-live' | 'nominatim-live' | 'geodesic-fallback';
  sourceUrl: string;
}

export interface LiveWeatherSnapshot {
  temperatureC: number;
  windSpeedKmh: number;
  cloudCoverPct: number;
  source: 'open-meteo-forecast-live' | 'unavailable';
  sourceUrl: string;
}

const geoCache = new BoundedLruMap<string, GeoLocation>(256);

export function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const R = 6371.0088;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Number((R * c).toFixed(1));
}

export async function geocodeCityLive(cityQuery: string): Promise<GeoLocation> {
  const normalized = cityQuery.trim();
  const cacheKey = normalized.toLowerCase();
  const cached = geoCache.get(cacheKey);
  if (cached) return cached;

  const openMeteoUrl = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(normalized)}&count=1&language=en&format=json`;
  try {
    const data = await fetchJsonWithTimeout<{
      results?: Array<{
        name: string;
        country?: string;
        country_code?: string;
        latitude: number;
        longitude: number;
      }>;
    }>(openMeteoUrl, { Accept: 'application/json' });

    const hit = data.results?.[0];
    if (hit) {
      const loc: GeoLocation = {
        name: hit.name,
        country: hit.country ?? 'Unknown',
        countryCode: hit.country_code ?? 'XX',
        latitude: hit.latitude,
        longitude: hit.longitude,
        source: 'open-meteo-geocoding-live',
        sourceUrl: openMeteoUrl,
      };
      geoCache.set(cacheKey, loc);
      return loc;
    }
  } catch {
    // Fall through to Nominatim
  }

  const nominatimUrl = `https://nominatim.openstreetmap.org/search?q=${encodeURIComponent(normalized)}&format=json&limit=1`;
  try {
    const list = await fetchJsonWithTimeout<
      Array<{ display_name: string; lat: string; lon: string }>
    >(nominatimUrl, { Accept: 'application/json' });
    const hit = list?.[0];
    if (hit) {
      const loc: GeoLocation = {
        name: normalized,
        country: hit.display_name.split(',').pop()?.trim() ?? 'Unknown',
        countryCode: 'XX',
        latitude: Number(hit.lat),
        longitude: Number(hit.lon),
        source: 'nominatim-live',
        sourceUrl: nominatimUrl,
      };
      geoCache.set(cacheKey, loc);
      return loc;
    }
  } catch {
    // Offline fallback anchors below
  }

  const offlineAnchors: Record<string, [number, number, string, string]> = {
    paris: [48.8566, 2.3522, 'France', 'FR'],
    lisbon: [38.7223, -9.1393, 'Portugal', 'PT'],
    london: [51.5074, -0.1278, 'United Kingdom', 'GB'],
    davos: [46.8027, 9.836, 'Switzerland', 'CH'],
    zurich: [47.3769, 8.5417, 'Switzerland', 'CH'],
    madrid: [40.4168, -3.7038, 'Spain', 'ES'],
    berlin: [52.52, 13.405, 'Germany', 'DE'],
    tokyo: [35.6762, 139.6503, 'Japan', 'JP'],
    kyoto: [35.0116, 135.7681, 'Japan', 'JP'],
    boston: [42.3601, -71.0589, 'United States', 'US'],
    'new york': [40.7128, -74.006, 'United States', 'US'],
    austin: [30.2672, -97.7431, 'United States', 'US'],
    'san francisco': [37.7749, -122.4194, 'United States', 'US'],
    'sao paulo': [-23.5505, -46.6333, 'Brazil', 'BR'],
    'buenos aires': [-34.6037, -58.3816, 'Argentina', 'AR'],
  };

  const anchor = offlineAnchors[cacheKey];
  if (anchor) {
    return {
      name: normalized,
      country: anchor[2],
      countryCode: anchor[3],
      latitude: anchor[0],
      longitude: anchor[1],
      source: 'geodesic-fallback',
      sourceUrl: openMeteoUrl,
    };
  }

  throw new Error(
    `Could not geocode city "${normalized}" via Open-Meteo or Nominatim (offline or unknown location).`,
  );
}

export async function fetchLiveWeather(lat: number, lon: number): Promise<LiveWeatherSnapshot> {
  const url = `https://api.open-meteo.com/v1/forecast?latitude=${lat.toFixed(3)}&longitude=${lon.toFixed(3)}&current=temperature_2m,wind_speed_10m,cloud_cover`;
  try {
    const data = await fetchJsonWithTimeout<{
      current?: { temperature_2m?: number; wind_speed_10m?: number; cloud_cover?: number };
    }>(url);
    if (data.current) {
      return {
        temperatureC: Number(data.current.temperature_2m ?? 15),
        windSpeedKmh: Number(data.current.wind_speed_10m ?? 12),
        cloudCoverPct: Number(data.current.cloud_cover ?? 40),
        source: 'open-meteo-forecast-live',
        sourceUrl: url,
      };
    }
  } catch {
    // Graceful unavailable marker
  }
  return {
    temperatureC: 16,
    windSpeedKmh: 12,
    cloudCoverPct: 45,
    source: 'unavailable',
    sourceUrl: url,
  };
}

export async function computeLiveRouteEmissions(originCity: string, destinationCity: string) {
  const [orig, dest] = await Promise.all([
    geocodeCityLive(originCity),
    geocodeCityLive(destinationCity),
  ]);
  const destWeather = await fetchLiveWeather(dest.latitude, dest.longitude);

  const straightLineKm = haversineKm(orig.latitude, orig.longitude, dest.latitude, dest.longitude);
  const lonDiff = Math.abs(orig.longitude - dest.longitude);
  const railViable = straightLineKm >= 20 && straightLineKm <= 1850 && lonDiff < 32;

  const railDistanceKm = Number((straightLineKm * 1.18).toFixed(1));
  const flightDistanceKm = Number((straightLineKm * 1.09 + 95).toFixed(1));

  const railFactor =
    orig.countryCode === 'FR' || orig.countryCode === 'CH' || orig.countryCode === 'SE'
      ? 0.014
      : orig.countryCode === 'JP'
        ? 0.022
        : 0.029;
  const flightFactor = straightLineKm < 1500 ? 0.158 : 0.116;

  const railCo2Kg = railViable ? Number((railDistanceKm * railFactor).toFixed(2)) : null;
  const flightCo2Kg = Number((flightDistanceKm * flightFactor).toFixed(2));
  const safFlightCo2Kg = Number((flightCo2Kg * 0.68).toFixed(2));

  const railHours = railViable ? Number((railDistanceKm / 165).toFixed(1)) : null;
  const flightHours = Number((straightLineKm / 780 + 1.1).toFixed(1));

  const railUsd = railViable ? Math.round(28 + railDistanceKm * 0.145) : null;
  const flightUsd = Math.round(75 + flightDistanceKm * 0.115);
  const safUsd = Math.round(flightUsd * 1.14);

  const recommendedMode = railViable ? 'high-speed-rail' : 'saf-aviation';
  const selectedUsd = railUsd ?? safUsd;
  const selectedCo2Kg = railCo2Kg ?? safFlightCo2Kg;
  const co2SavedKg = Number(Math.max(0, flightCo2Kg - selectedCo2Kg).toFixed(2));

  const highCostCountries = new Set(['CH', 'GB', 'US', 'NO', 'SG', 'DK']);
  const midCostCountries = new Set(['FR', 'DE', 'JP', 'NL', 'SE', 'AU', 'CA', 'AT']);
  const nightlyUsd = highCostCountries.has(dest.countryCode)
    ? 220
    : midCostCountries.has(dest.countryCode)
      ? 165
      : 125;
  const lodging3NightsUsd = nightlyUsd * 3;
  const offsetCostUsd = Number((selectedCo2Kg * 0.048).toFixed(2));

  return {
    route: `${orig.name} (${orig.countryCode}) → ${dest.name} (${dest.countryCode})`,
    origin_coords: { lat: orig.latitude, lon: orig.longitude, country: orig.country },
    destination_coords: { lat: dest.latitude, lon: dest.longitude, country: dest.country },
    great_circle_km: straightLineKm,
    rail_viable: railViable,
    rail_distance_km: railDistanceKm,
    rail_hours: railHours,
    flight_distance_km: flightDistanceKm,
    flight_hours: flightHours,
    recommended_mode: recommendedMode,
    transit_cost_usd: selectedUsd,
    estimated_lodging_3n_usd: lodging3NightsUsd,
    total_travel_usd: selectedUsd + lodging3NightsUsd,
    selected_co2_kg: selectedCo2Kg,
    flight_baseline_co2_kg: flightCo2Kg,
    co2_saved_kg: co2SavedKg,
    offset_cost_usd: offsetCostUsd,
    destination_live_weather: {
      temperature_c: destWeather.temperatureC,
      wind_speed_kmh: destWeather.windSpeedKmh,
      cloud_cover_pct: destWeather.cloudCoverPct,
    },
    methodology: 'WGS-84 Haversine + DEFRA/EEA Lifecycle Factors (with radiative forcing)',
    data_sources: [orig.source, dest.source, destWeather.source],
    provenance_urls: [orig.sourceUrl, dest.sourceUrl, destWeather.sourceUrl],
  };
}
