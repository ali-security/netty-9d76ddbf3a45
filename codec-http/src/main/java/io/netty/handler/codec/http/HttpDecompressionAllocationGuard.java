/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.codec.http;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

/**
 * Caps the size of every decompressed buffer that a content decoder forwards downstream to the
 * {@code maxAllocation} configured on {@link HttpContentDecompressor}.
 * <p>
 * The {@code gzip} and {@code deflate} decoders honor {@code maxAllocation} natively. The {@code br}
 * (Brotli) and {@code zstd} decoders available at this version can not bound the size of the buffers they
 * produce, so without this handler the configured {@code maxAllocation} is silently ignored for these
 * encodings and a small, highly compressed body is handed to the rest of the pipeline in arbitrarily large
 * buffers (CVE-2026-42587).
 * <p>
 * This handler is added to the decompression {@link io.netty.channel.embedded.EmbeddedChannel} directly after
 * the decoder. Any decompressed buffer larger than {@code maxAllocation} is forwarded as consecutive slices of
 * at most {@code maxAllocation} bytes, so the decoder keeps streaming and every buffer that reaches the
 * {@link HttpContent} consumers respects the configured limit. This matches the {@code maxAllocation}
 * semantics of the decoders that support it natively: an upper bound for the size of each decompressed
 * output buffer, not a limit on the total size of the decompressed message. The memory a decoder itself
 * allocates within a single decode call is governed by the decoder in {@code netty-codec}.
 * <p>
 * A {@code maxAllocation} of {@code 0} means "not limited", matching the {@link HttpContentDecompressor}
 * contract, so this handler is a pass-through unless a limit was configured.
 */
final class HttpDecompressionAllocationGuard extends ChannelInboundHandlerAdapter {

    private final int maxAllocation;

    HttpDecompressionAllocationGuard(int maxAllocation) {
        this.maxAllocation = maxAllocation;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (maxAllocation > 0 && msg instanceof ByteBuf) {
            ByteBuf buf = (ByteBuf) msg;
            if (buf.readableBytes() > maxAllocation) {
                try {
                    while (buf.isReadable()) {
                        ctx.fireChannelRead(buf.readRetainedSlice(Math.min(buf.readableBytes(), maxAllocation)));
                    }
                } finally {
                    buf.release();
                }
                return;
            }
        }
        ctx.fireChannelRead(msg);
    }
}
