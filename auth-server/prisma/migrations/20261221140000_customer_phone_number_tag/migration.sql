-- Keep existing rows readable until the customer phone backfill completes.
ALTER TABLE "CustomerPhone" ADD COLUMN "numberTag" TEXT;

CREATE INDEX "CustomerPhone_numberTag_idx" ON "CustomerPhone"("numberTag");
