/* frame_test: raw guest client for the supervisor ISurfaceComposer
 * subset (P4b first guest-drawn frame). Speaks A14 libgui parcel
 * shapes directly over the skernel binder shim -- no libgui, whose
 * GraphicBuffer unflatten would call the guest gralloc mapper
 * importBuffer (unavailable in the sandbox; fake mapper is next).
 *
 * Flow: getService("SurfaceFlinger") -> createConnection (code 3)
 * -> createSurface (code 1) -> IGraphicBufferProducer connect (9),
 * dequeueBuffer (2), requestBuffer (1) [GB01 flattenable + memfd],
 * mmap, draw color bars + moving block, queueBuffer (6). Repeat.
 * Supervisor composites queued buffer to --frame-file; host app
 * blits it to a SurfaceView.
 *
 * Build musl static-pie for app domain (glibc startup dies SIGSYS
 * on set_robust_list/rseq in untrusted_app, P4a). Protocol helpers
 * are shared with binder_test.c by inclusion so the raw binder
 * framing cannot drift between the two tests. */
#define main binder_test_main_unused
#include "binder_test.c"
#undef main

static uint32_t r_binder_handle(struct reader *r) {
    struct flat_binder_object o;
    memset(&o, 0, sizeof(o));
    if (r->pos + sizeof(o) <= r->size)
        memcpy(&o, r->data + r->pos, sizeof(o));
    r->pos += sizeof(o);
    (void)r_i32(r); /* stability word */
    if (o.type == BINDER_TYPE_HANDLE) return o.u.handle;
    printf("frame_test: expected HANDLE object, type=%#x\n", o.type);
    return 0;
}
static void p_string8(struct parcel *p, const char *s) {
    size_t len = strlen(s);
    p_i32(p, (int32_t)len);
    size_t bytes = (len + 1 + 3) & ~(size_t)3;
    memset(p->data + p->size, 0, bytes);
    memcpy(p->data + p->size, s, len);
    p->size += bytes;
}
static void p_null_binder(struct parcel *p) {
    struct flat_binder_object o = { 0 };
    o.type = BINDER_TYPE_BINDER;
    p->offsets[p->noffsets++] = p->size;
    memcpy(p->data + p->size, &o, sizeof(o));
    p->size += sizeof(o);
    p_i32(p, 0); /* stability UNDECLARED for null */
}

int main(int argc, char **argv) {
    int frames = argc > 1 ? atoi(argv[1]) : 90;
    int width = argc > 2 ? atoi(argv[2]) : 720;
    int height = argc > 3 ? atoi(argv[3]) : 1280;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (open_binder() < 0) {
        printf("FRAME-TEST FAIL open_binder errno=%s\n",
               strerror(errno));
        return 1;
    }
    struct parcel in = { 0 }, reply = { 0 };
    /* getService("SurfaceFlinger") on handle 0 */
    p_token(&in, "android.os.IServiceManager");
    p_string16(&in, "SurfaceFlinger");
    int rc = transact(0, 1, &in, &reply, 0);
    if (rc != 0) {
        printf("FRAME-TEST FAIL getService rc=%d\n", rc);
        return 1;
    }
    struct reader r = { reply.data, reply.size, 0 };
    (void)r_i32(&r); /* exception */
    uint32_t sf = r_binder_handle(&r);
    printf("frame_test: SurfaceFlinger handle=%u\n", sf);
    if (!sf) return 1;

    /* ISurfaceComposer::createConnection, code FIRST+2 = 3 */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.ui.ISurfaceComposer");
    rc = transact(sf, 3, &in, &reply, 0);
    if (rc != 0) { printf("FRAME-TEST FAIL createConnection rc=%d\n", rc); return 1; }
    r = (struct reader){ reply.data, reply.size, 0 };
    (void)r_i32(&r);
    uint32_t client = r_binder_handle(&r);
    printf("frame_test: ISurfaceComposerClient handle=%u\n", client);
    if (!client) return 1;

    /* ISurfaceComposerClient::createSurface, code FIRST+0 = 1
     * (name, flags, parent, metadata-count) */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.gui.ISurfaceComposerClient");
    p_string16(&in, "skernel-frame-test"); /* writeUtf8AsUtf16 */
    p_i32(&in, 0); /* flags */
    p_null_binder(&in); /* parent */
    p_i32(&in, 0); /* LayerMetadata: empty map */
    rc = transact(client, 1, &in, &reply, 0);
    if (rc != 0) { printf("FRAME-TEST FAIL createSurface rc=%d\n", rc); return 1; }
    r = (struct reader){ reply.data, reply.size, 0 };
    (void)r_i32(&r); /* exception */
    int32_t result_marker = r_i32(&r); /* readParcelable marker */
    int32_t result_size = r_i32(&r); /* CreateSurfaceResult size */
    if (result_marker != 1) return 1;
    uint32_t handle = r_binder_handle(&r);
    int32_t layer_id = r_i32(&r);
    char layer_name[64] = "";
    r_string16(&r, layer_name, sizeof(layer_name));
    int32_t transform_hint = r_i32(&r);
    printf("frame_test: createSurface size=%d handle=%u layerId=%d "
           "name=%s transformHint=%d\n", result_size, handle,
           layer_id, layer_name, transform_hint);
    if (!handle) return 1;
    /* Real CreateSurfaceResult carries no producer (BLAST clients
     * allocate locally); raw test uses the pre-created
     * skernel.producer service like libgui_test. */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_string16(&in, "skernel.producer");
    rc = transact(0, 1, &in, &reply, 0);
    if (rc != 0) { printf("FRAME-TEST FAIL getService producer rc=%d\n", rc); return 1; }
    r = (struct reader){ reply.data, reply.size, 0 };
    (void)r_i32(&r);
    uint32_t gbp = r_binder_handle(&r);
    printf("frame_test: skernel.producer handle=%u\n", gbp);
    if (!gbp) return 1;

    /* IGraphicBufferProducer::connect, code FIRST+8 = 9
     * (listener-nonnull=0, api=1 CPU, producerControlledByApp=1) */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.gui.IGraphicBufferProducer");
    p_i32(&in, 0);
    p_i32(&in, 1);
    p_i32(&in, 1);
    rc = transact(gbp, 9, &in, &reply, 0);
    if (rc != 0) { printf("FRAME-TEST FAIL connect rc=%d\n", rc); return 1; }
    /* connect reply is QueueBufferOutput flattenable + status,
     * same exact 61B shape as queueBuffer (fix10). */
    r = (struct reader){ reply.data, reply.size, 0 };
    if (r_i32(&r) != 61 || r_i32(&r) != 0) {
        printf("FRAME-TEST FAIL connect reply shape\n");
        return 1;
    }
    r.pos += 61;
    while (r.pos % 4) r.pos++;
    if (r_i32(&r) != 0) {
        printf("FRAME-TEST FAIL connect status\n");
        return 1;
    }
    printf("frame_test: producer connected\n");

    /* query WIDTH=0/HEIGHT=1 (system/window.h), code 8 */
    for (int what = 0; what <= 1; what++) {
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.gui.IGraphicBufferProducer");
        p_i32(&in, what);
        rc = transact(gbp, 8, &in, &reply, 0);
        r = (struct reader){ reply.data, reply.size, 0 };
        printf("frame_test: query(%d)=%d rc=%d\n", what, r_i32(&r), rc);
    }

    void *maps[4] = { 0, 0, 0, 0 };
    int map_fd[4] = { -1, -1, -1, -1 };
    for (int frame = 0; frame < frames; frame++) {
        /* dequeueBuffer(w,h,format=1,usage u64,getTimestamps=0),
         * code 2 -- exact BpGraphicBufferProducer shape (P5a) */
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.gui.IGraphicBufferProducer");
        p_i32(&in, width);
        p_i32(&in, height);
        p_i32(&in, 1);
        p_i32(&in, 0x33); /* usage lo */
        p_i32(&in, 0);    /* usage hi */
        p_i32(&in, 0);    /* getFrameTimestamps=false */
        rc = transact(gbp, 2, &in, &reply, 0);
        if (rc != 0) { printf("FRAME-TEST FAIL dequeue rc=%d\n", rc); return 1; }
        r = (struct reader){ reply.data, reply.size, 0 };
        int32_t slot = r_i32(&r);
        int32_t fence_len = r_i32(&r);   /* Fence flattenable */
        int32_t fence_fds = r_i32(&r);
        int32_t fence_hasfd = r_i32(&r);
        (void)r_i32(&r); (void)r_i32(&r); /* bufferAge u64 */
        int32_t status = r_i32(&r);
        /* status may carry BUFFER_NEEDS_REALLOCATION (1<<0) */
        if (slot < 0 || slot >= 4 || (status & ~1) != 0 ||
            fence_len != 4 || fence_fds != 0 || fence_hasfd != 0) {
            printf("FRAME-TEST FAIL dequeue slot=%d status=%d "
                   "fence len=%d fds=%d hasfd=%d\n",
                   slot, status, fence_len, fence_fds, fence_hasfd);
            return 1;
        }
        if (!maps[slot]) {
            /* requestBuffer(slot), code 1 -> GB01 + memfd */
            memset(&in, 0, sizeof(in));
            p_token(&in, "android.gui.IGraphicBufferProducer");
            p_i32(&in, slot);
            rc = transact(gbp, 1, &in, &reply, 0);
            if (rc != 0) { printf("FRAME-TEST FAIL requestBuffer rc=%d\n", rc); return 1; }
            r = (struct reader){ reply.data, reply.size, 0 };
            int32_t nonnull = r_i32(&r);
            int32_t flat_len = r_i32(&r);
            int32_t fd_count = r_i32(&r);
            int32_t gb[32] = { 0 };
            int gb_words = flat_len / 4;
            if (gb_words > 32) gb_words = 32;
            for (int i = 0; i < gb_words; i++) gb[i] = r_i32(&r);
            struct binder_fd_object fo;
            memset(&fo, 0, sizeof(fo));
            if (r.pos + sizeof(fo) <= r.size)
                memcpy(&fo, r.data + r.pos, sizeof(fo));
            r.pos += sizeof(fo);
            int32_t rstatus = r_i32(&r);
            printf("frame_test: requestBuffer slot=%d nonnull=%d "
                   "flatLen=%d fdCount=%d GB01=%#x %dx%d stride=%d "
                   "fmt=%d numFds=%d fd=%u status=%d\n",
                   slot, nonnull, flat_len, fd_count, gb[0], gb[1],
                   gb[2], gb[3], gb[4], gb[10], fo.fd, rstatus);
            if (!nonnull || gb[0] != 0x47423031 || fd_count != 1 ||
                fo.type != BINDER_TYPE_FD || (int)fo.fd < 0) {
                printf("FRAME-TEST FAIL bad GraphicBuffer parcel\n");
                return 1;
            }
            map_fd[slot] = (int)fo.fd;
            maps[slot] = mmap(NULL, (size_t)width * height * 4,
                              PROT_READ | PROT_WRITE, MAP_SHARED,
                              map_fd[slot], 0);
            if (maps[slot] == MAP_FAILED) {
                printf("FRAME-TEST FAIL mmap memfd errno=%s\n",
                       strerror(errno));
                return 1;
            }
        }
        /* draw: vertical color bars + moving white block + border */
        uint32_t *px = maps[slot];
        static const uint32_t bars[7] = {
            0xff0000ffU, 0xff00ff00U, 0xffff0000U, 0xff00ffffU,
            0xffffff00U, 0xffff00ffU, 0xffffffffU
        }; /* ABGR in memory = RGBA bytes */
        for (int y = 0; y < height; y++) {
            uint32_t *row = px + (size_t)y * width;
            for (int x = 0; x < width; x++) {
                int bar = x * 7 / width;
                if (bar > 6) bar = 6;
                row[x] = bars[bar];
            }
        }
        int bw = width / 4, bh = height / 8;
        int bx = frames > 1 ? (width - bw) * frame / (frames - 1) : 0;
        int by = height / 2 - bh / 2;
        for (int y = by; y < by + bh; y++)
            for (int x = bx; x < bx + bw; x++)
                px[(size_t)y * width + x] = 0xff000000U;
        for (int x = 0; x < width; x++) {
            px[x] = 0xffffffffU;
            px[(size_t)(height - 1) * width + x] = 0xffffffffU;
        }
        /* queueBuffer(slot, QueueBufferInput flattenable), code 6
         * -- exact BpGraphicBufferProducer shape (P5a fix10).
         * Input payload 61B: i64 timestamp, 2xi32, crop Rect
         * 4xi32, i32 scalingMode, u32 transform, u32
         * stickyTransform, u8 async, Fence flattenable (4B:
         * hasFd=0), empty Region (4B count=0), empty HdrMetadata
         * (4B type=0), i32 api=1 (CPU). Parcel pads payload to 4.
         * Reply: QueueBufferOutput flattenable (61B: u32 w/h/
         * transformHint/numPending, u64 nextFrameNumber, u8
         * bufferReplaced, u32 maxBufferCount, empty
         * FrameEventHistoryDelta 28B, i32 result), pad to 4,
         * i32 status. The old 40B output made guest libgui
         * unlockAndPost return NO_MEMORY -12. */
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.gui.IGraphicBufferProducer");
        p_i32(&in, slot);
        p_i32(&in, 61); /* QueueBufferInput flattened len */
        p_i32(&in, 0);  /* fd count */
        {
            unsigned char payload[61] = { 0 };
            int32_t api = 1;
            memcpy(payload + 57, &api, 4);
            memcpy(in.data + in.size, payload, sizeof(payload));
            in.size += sizeof(payload);
            while (in.size % 4) in.data[in.size++] = 0;
        }
        rc = transact(gbp, 6, &in, &reply, 0);
        if (rc != 0) { printf("FRAME-TEST FAIL queue rc=%d\n", rc); return 1; }
        r = (struct reader){ reply.data, reply.size, 0 };
        int32_t out_len = r_i32(&r);
        int32_t out_fds = r_i32(&r);
        int32_t out_w = r_i32(&r);
        int32_t out_h = r_i32(&r);
        (void)r_i32(&r); /* transformHint */
        (void)r_i32(&r); /* numPendingBuffers */
        (void)r_i32(&r); (void)r_i32(&r); /* nextFrameNumber u64 */
        unsigned char out_replaced = r.pos < r.size ?
            r.data[r.pos] : 0xff;
        r.pos += 1;      /* bufferReplaced: ONE byte */
        int32_t out_max = r_i32(&r);
        r.pos += 28;     /* empty FrameEventHistoryDelta */
        int32_t out_result = r_i32(&r);
        while (r.pos % 4) r.pos++; /* parcel payload padding */
        int32_t qstatus = r_i32(&r);
        if (out_len != 61 || out_fds != 0 || out_w != width ||
            out_h != height || out_replaced != 0 || out_max != 4 ||
            out_result != 0 || qstatus != 0) {
            printf("FRAME-TEST FAIL queue reply len=%d fds=%d "
                   "%dx%d replaced=%u max=%d result=%d status=%d\n",
                   out_len, out_fds, out_w, out_h, out_replaced,
                   out_max, out_result, qstatus);
            return 1;
        }
        if (frame == 0 || frame == frames - 1)
            printf("frame_test: queued frame %d slot=%d\n", frame, slot);
        if (frame + 1 < frames) usleep(16000);
    }
    printf("FRAME-TEST PASS frames=%d %dx%d\n", frames, width, height);
    return 0;
}
