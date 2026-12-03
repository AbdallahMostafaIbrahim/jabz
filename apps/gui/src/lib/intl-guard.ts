// WebKitGTK reports the POSIX locale as navigator.language (e.g. "c" under
// LANG=C.UTF-8), which is not a valid BCP 47 tag, so `new Intl.NumberFormat(
// navigator.language)` throws RangeError. uPlot does exactly that when its
// module loads. Fall back to the default locale instead of crashing.
// Imported first in main.tsx so it runs before any other module.

type Ctor = new (locales?: string | string[], options?: object) => object;

function guard(name: "NumberFormat" | "DateTimeFormat") {
  const Orig = Intl[name] as unknown as Ctor;
  function Guarded(this: unknown, locales?: string | string[], options?: object) {
    try {
      return new Orig(locales, options);
    } catch (e) {
      if (e instanceof RangeError) return new Orig("en-US", options);
      throw e;
    }
  }
  Guarded.prototype = Orig.prototype;
  Object.setPrototypeOf(Guarded, Orig);
  (Intl as unknown as Record<string, unknown>)[name] = Guarded;
}

guard("NumberFormat");
guard("DateTimeFormat");

export {};
