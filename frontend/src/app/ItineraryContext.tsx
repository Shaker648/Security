import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';

import type { Flight } from '../api/schemas';
import type { ItineraryLeg } from '../security/payment';

interface ItineraryValue {
  legs: ItineraryLeg[];
  passengers: number;
  totalMinor: number;
  currency: 'EGP' | 'USD' | 'EUR';
  add: (flight: Flight) => void;
  remove: (flightNo: string) => void;
  setPassengers: (count: number) => void;
  clear: () => void;
}

const ItineraryContext = createContext<ItineraryValue | null>(null);

/** One PNR carries at most nine passengers under the IATA record locator format. */
const MAX_PASSENGERS = 9;
/** Outbound, return, and two connections is as complex as this project goes. */
const MAX_LEGS = 4;

export function ItineraryProvider({ children }: { children: ReactNode }) {
  const [legs, setLegs] = useState<ItineraryLeg[]>([]);
  const [passengers, setPassengerCount] = useState(1);

  const add = useCallback((flight: Flight) => {
    setLegs((current) => {
      // Selecting the same flight twice is a mis-click, not an intent to buy
      // two of it — seats are per passenger, which is the separate control.
      if (current.some((leg) => leg.flightNo === flight.flightNo)) return current;
      if (current.length >= MAX_LEGS) return current;

      return [
        ...current,
        {
          flightNo: flight.flightNo,
          origin: flight.origin,
          destination: flight.destination,
          departsAt: flight.departsAt,
          fareMinor: flight.fareMinor,
        },
      ];
    });
  }, []);

  const remove = useCallback((flightNo: string) => {
    setLegs((current) => current.filter((leg) => leg.flightNo !== flightNo));
  }, []);

  const setPassengers = useCallback((count: number) => {
    // Clamped here as well as in the input's own attributes: `max` on a number
    // field is advisory and does not survive a scripted change event.
    if (!Number.isInteger(count)) return;
    setPassengerCount(Math.min(Math.max(count, 1), MAX_PASSENGERS));
  }, []);

  const clear = useCallback(() => {
    setLegs([]);
    setPassengerCount(1);
  }, []);

  // The total is recomputed here for display only. The authoritative figure is
  // the one the server recalculates from the flight numbers — a client-supplied
  // total is the classic way a seat gets bought for one pound.
  const totalMinor = useMemo(
    () => legs.reduce((sum, leg) => sum + leg.fareMinor, 0) * passengers,
    [legs, passengers],
  );

  const value = useMemo(
    () => ({
      legs,
      passengers,
      totalMinor,
      currency: 'EGP' as const,
      add,
      remove,
      setPassengers,
      clear,
    }),
    [legs, passengers, totalMinor, add, remove, setPassengers, clear],
  );

  return <ItineraryContext.Provider value={value}>{children}</ItineraryContext.Provider>;
}

export function useItinerary(): ItineraryValue {
  const ctx = useContext(ItineraryContext);
  if (!ctx) throw new Error('useItinerary used outside ItineraryProvider');
  return ctx;
}

export { MAX_LEGS, MAX_PASSENGERS };
