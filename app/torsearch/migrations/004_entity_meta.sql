-- What a page said about an entity it mentioned: a magnet's claimed name/size/trackers,
-- where an IP address appeared (header, link). Per sighting, since the same infohash
-- can be labelled differently on different sites.
ALTER TABLE entity_sightings ADD COLUMN meta jsonb NOT NULL DEFAULT '{}';
