export default function Loading() {
  return (
    <div className="mx-auto w-full max-w-7xl animate-pulse space-y-4 px-4 py-8 sm:px-6 lg:px-8">
      <div className="h-8 w-64 rounded bg-zinc-800/60" />
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="h-24 rounded-lg bg-zinc-900/60" />
        ))}
      </div>
      <div className="h-64 rounded-lg bg-zinc-900/40" />
    </div>
  );
}
