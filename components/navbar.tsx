"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState } from "react";
import { ShieldCheck, LogOut, LayoutDashboard, User, Menu } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";

interface NavbarProps {
  user?: {
    id: string;
    email: string;
    name: string | null;
  } | null;
}

export function Navbar({ user }: NavbarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  async function handleLogout() {
    setIsLoggingOut(true);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      router.push("/login");
      router.refresh();
    } catch (error) {
      console.error("Logout failed", error);
    } finally {
      setIsLoggingOut(false);
    }
  }

  return (
    <header className="sticky top-0 z-40 w-full border-b border-zinc-800/80 bg-zinc-950/80 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-7xl items-center justify-between px-4 sm:px-6">
        {/* Brand */}
        <div className="flex min-w-0 items-center gap-3 sm:gap-6">
          <Link
            href={user ? "/dashboard" : "/"}
            className="group flex items-center gap-2.5 transition-opacity hover:opacity-90"
          >
            <div className="flex h-7 w-7 items-center justify-center rounded-md border border-zinc-700 bg-zinc-900 text-zinc-100 shadow-sm">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold tracking-tight text-white">
                Reqly
              </span>
              <span className="hidden rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 text-[10px] font-mono text-zinc-400 min-[380px]:inline">
                preview
              </span>
            </div>
          </Link>

          {user && (
            <nav className="hidden md:flex items-center gap-1">
              <Link
                href="/dashboard"
                className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  pathname === "/dashboard"
                    ? "bg-zinc-800 text-white"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                }`}
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                Dashboard
              </Link>
            </nav>
          )}
        </div>

        {/* Right side Actions */}
        <div className="flex shrink-0 items-center gap-2 sm:gap-3">
          {user ? (
            <div className="flex items-center gap-2 sm:gap-3">
              <div className="hidden sm:flex items-center gap-2 rounded-md border border-zinc-800 bg-zinc-900/60 px-2.5 py-1 text-xs text-zinc-300">
                <User className="h-3.5 w-3.5 text-zinc-500" />
                <span className="max-w-[160px] truncate font-medium">
                  {user.name || user.email}
                </span>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={handleLogout}
                disabled={isLoggingOut}
                className="hidden h-8 border-zinc-800 bg-zinc-900/80 text-xs text-zinc-300 hover:bg-zinc-800 hover:text-white md:inline-flex"
              >
                <LogOut className="mr-1.5 h-3.5 w-3.5" />
                {isLoggingOut ? "Logging out..." : "Log out"}
              </Button>
              <Button
                variant="outline"
                size="icon"
                onClick={() => setMenuOpen(true)}
                aria-label="Open navigation menu"
                className="h-10 w-10 border-zinc-800 bg-zinc-900/80 text-zinc-300 hover:bg-zinc-800 hover:text-white md:hidden"
              >
                <Menu className="h-5 w-5" />
              </Button>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <Link href="/login">
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-8 text-xs text-zinc-300 hover:bg-zinc-900 hover:text-white"
                >
                  Log in
                </Button>
              </Link>
              <Link href="/signup">
                <Button
                  size="sm"
                  className="h-8 bg-zinc-100 text-xs font-medium text-zinc-950 hover:bg-zinc-200"
                >
                  Get Started
                </Button>
              </Link>
            </div>
          )}
        </div>
      </div>
      {user && (
        <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
          <SheetContent
            side="right"
            className="border-zinc-800 bg-zinc-950 text-zinc-100"
          >
            <SheetHeader className="border-b border-zinc-800/80">
              <SheetTitle className="flex items-center gap-2 text-sm text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                Reqly
              </SheetTitle>
            </SheetHeader>
            <div className="flex flex-1 flex-col gap-1 overflow-y-auto px-4">
              <SheetClose
                nativeButton={false}
                render={
                  <Link
                    href="/dashboard"
                    className={`flex min-h-11 items-center gap-2 rounded-md px-3 text-sm font-medium transition-colors ${
                      pathname === "/dashboard"
                        ? "bg-zinc-800 text-white"
                        : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                    }`}
                  />
                }
              >
                <LayoutDashboard className="h-4 w-4" />
                Dashboard
              </SheetClose>
            </div>
            <div className="space-y-3 border-t border-zinc-800/80 p-4">
              <div className="flex items-center gap-2 text-xs text-zinc-300">
                <User className="h-4 w-4 shrink-0 text-zinc-500" />
                <span className="truncate font-medium">
                  {user.name || user.email}
                </span>
              </div>
              <Button
                variant="outline"
                onClick={handleLogout}
                disabled={isLoggingOut}
                className="h-11 w-full border-zinc-800 bg-zinc-900/80 text-sm text-zinc-300 hover:bg-zinc-800 hover:text-white"
              >
                <LogOut className="mr-2 h-4 w-4" />
                {isLoggingOut ? "Logging out..." : "Log out"}
              </Button>
            </div>
          </SheetContent>
        </Sheet>
      )}
    </header>
  );
}
