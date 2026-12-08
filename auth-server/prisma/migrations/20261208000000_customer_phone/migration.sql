CREATE TABLE "CustomerPhone" (
    "userId" TEXT PRIMARY KEY REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    "encryptedNumber" TEXT NOT NULL,
    "verifiedAt" TIMESTAMP(3) NOT NULL
);

CREATE FUNCTION clear_deleted_customer_phone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status = 'DELETED' THEN
        DELETE FROM "CustomerPhone" WHERE "userId" = NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER clear_deleted_customer_phone
AFTER UPDATE OF status ON "User" FOR EACH ROW
WHEN (OLD.status IS DISTINCT FROM NEW.status)
EXECUTE FUNCTION clear_deleted_customer_phone();
